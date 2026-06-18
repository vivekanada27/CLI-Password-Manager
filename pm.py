import argparse
import sys
import getpass
import base64
import os
import json
import time

import vault
import lockout
import validation

def print_err(msg: str) -> None:
    print(f"Error: {msg}", file=sys.stderr)

def handle_add(args, filepath: str, key: bytes, vault_data: dict):
    # Website validation
    website = args.website
    if not website:
        website = input("Website URL or domain: ")
    try:
        website = validation.validate_website(website)
    except ValueError as e:
        print_err(str(e))
        sys.exit(1)

    # Check duplicate
    if website in vault_data["entries"]:
        overwrite = input(f"An entry for '{website}' already exists. Overwrite? (y/N): ").strip().lower()
        if overwrite not in ('y', 'yes'):
            print("Operation aborted.")
            return

    # Username validation
    username = args.username
    if not username:
        username = input("Username: ")
    try:
        username = validation.validate_non_empty(username, "Username")
    except ValueError as e:
        print_err(str(e))
        sys.exit(1)

    # Password prompt & validation
    password = getpass.getpass("Password: ")
    try:
        password = validation.validate_non_empty(password, "Password")
    except ValueError as e:
        print_err(str(e))
        sys.exit(1)

    # Encrypt & Save
    entry_dict = {
        "username": username,
        "password": password
    }
    enc_entry = vault.encrypt_data(key, entry_dict)
    vault_data["entries"][website] = enc_entry

    vault.atomic_write(filepath, vault_data)
    print(f"Credentials for '{website}' stored successfully.")

def handle_get(args, key: bytes, vault_data: dict):
    website = args.website
    try:
        website = validation.validate_website(website)
    except ValueError as e:
        print_err(str(e))
        sys.exit(1)

    if website not in vault_data["entries"]:
        print_err(f"No entry found for '{website}'.")
        sys.exit(1)

    enc_entry = vault_data["entries"][website]
    try:
        entry_dict = vault.decrypt_data(key, enc_entry)
    except vault.DecryptionError:
        print_err("Failed to decrypt the entry. The vault data may have been corrupted or tampered with.")
        sys.exit(1)

    print(f"\nCredentials for '{website}':")
    print(f"Username: {entry_dict['username']}")
    print(f"Password: {entry_dict['password']}")

def handle_list(key: bytes, vault_data: dict):
    entries = vault_data.get("entries", {})
    if not entries:
        print("No entries stored in the vault.")
        return

    print(f"\nStored Websites ({len(entries)}):")
    print("-" * 40)
    for site in sorted(entries.keys()):
        print(f"- {site}")
    print("-" * 40)

def handle_delete(args, filepath: str, key: bytes, vault_data: dict):
    website = args.website
    try:
        website = validation.validate_website(website)
    except ValueError as e:
        print_err(str(e))
        sys.exit(1)

    if website not in vault_data["entries"]:
        print_err(f"No entry found for '{website}'.")
        sys.exit(1)

    confirm = input(f"Are you sure you want to delete the entry for '{website}'? (y/N): ").strip().lower()
    if confirm in ('y', 'yes'):
        del vault_data["entries"][website]
        vault.atomic_write(filepath, vault_data)
        print(f"Entry for '{website}' successfully deleted.")
    else:
        print("Delete operation cancelled.")

def handle_change_master(filepath: str, old_key: bytes, vault_data: dict):
    print("\nChanging Master Password.")
    new_pw = getpass.getpass("Enter new Master Password: ")
    if not new_pw or not new_pw.strip():
        print_err("Master password cannot be empty.")
        sys.exit(1)
    confirm_pw = getpass.getpass("Confirm new Master Password: ")
    if new_pw != confirm_pw:
        print_err("New master passwords do not match.")
        sys.exit(1)

    # Derive new key
    new_salt = os.urandom(16)
    new_key = vault.derive_key(new_pw, new_salt)

    # Re-encrypt verifier
    verifier_payload = {"marker": "VAULT_VERIFIER"}
    new_verifier = vault.encrypt_data(new_key, verifier_payload)

    # Re-encrypt all entries
    new_entries = {}
    for site, enc_entry in vault_data["entries"].items():
        try:
            entry_dict = vault.decrypt_data(old_key, enc_entry)
            new_enc_entry = vault.encrypt_data(new_key, entry_dict)
            new_entries[site] = new_enc_entry
        except vault.DecryptionError:
            print_err(f"Failed to decrypt entry for '{site}' during password migration. Aborting master password change.")
            sys.exit(1)

    # Update vault_data
    vault_data["salt"] = base64.b64encode(new_salt).decode('utf-8')
    vault_data["verifier"] = new_verifier
    vault_data["entries"] = new_entries
    
    # Write to vault
    vault.atomic_write(filepath, vault_data)
    print("Master password changed successfully. All credentials have been re-encrypted.")

def main():
    parser = argparse.ArgumentParser(
        description="Secure Command-Line Password Manager (AES-256-GCM)"
    )
    parser.add_argument(
        "-f", "--file",
        default="vault.json",
        help="Path to the vault JSON file (default: vault.json)"
    )

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # ADD command
    add_parser = subparsers.add_parser("add", help="Store new credentials")
    add_parser.add_argument("website", nargs="?", help="Website URL or domain")
    add_parser.add_argument("-u", "--username", help="Username for the entry")

    # GET command
    get_parser = subparsers.add_parser("get", help="Retrieve credentials for a website")
    get_parser.add_argument("website", help="Website URL or domain to retrieve")

    # LIST command
    list_parser = subparsers.add_parser("list", help="List all stored websites")

    # DELETE command
    delete_parser = subparsers.add_parser("delete", help="Remove a website entry")
    delete_parser.add_argument("website", help="Website URL or domain to delete")

    # CHANGE-MASTER command
    subparsers.add_parser("change-master", help="Change master password")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    vault_file = args.file

    try:
        # 1. Load vault and check lockout status
        vault_exists = os.path.exists(vault_file)
        vault_data = {}
        if vault_exists:
            try:
                with open(vault_file, 'r', encoding='utf-8') as f:
                    vault_data = json.load(f)
            except Exception as e:
                print_err(f"Failed to read vault file: {e}")
                sys.exit(1)

        # Check lockout
        lockout_data = vault_data.get("lockout", {"failed_attempts": 0, "lockout_until": None})
        is_locked, remaining = lockout.check_lockout(lockout_data)
        if is_locked:
            print_err(f"Vault is locked due to too many failed attempts. Try again in {remaining} seconds.")
            sys.exit(1)

        # 2. Initialize vault if running 'add' and vault doesn't exist
        if not vault_exists:
            if args.command != "add":
                print_err(f"Vault file '{vault_file}' does not exist. Initialize it by adding your first entry using the 'add' command.")
                sys.exit(1)

            print("No vault file found. Initializing a new secure vault.")
            m_pw = getpass.getpass("Create Master Password: ")
            if not m_pw or not m_pw.strip():
                print_err("Master password cannot be empty.")
                sys.exit(1)
            confirm_pw = getpass.getpass("Confirm Master Password: ")
            if m_pw != confirm_pw:
                print_err("Master passwords do not match.")
                sys.exit(1)

            # Generate key and verifier
            salt = os.urandom(16)
            key = vault.derive_key(m_pw, salt)
            
            # Verifier payload
            verifier_payload = {"marker": "VAULT_VERIFIER"}
            verifier_block = vault.encrypt_data(key, verifier_payload)

            vault_data = {
                "salt": base64.b64encode(salt).decode('utf-8'),
                "verifier": verifier_block,
                "lockout": lockout.reset_lockout(),
                "entries": {}
            }
            # Write initially
            vault.atomic_write(vault_file, vault_data)
            print("Vault initialized successfully.")

        # 3. Prompt for Master Password and Authenticate
        salt_b64 = vault_data.get("salt")
        if not salt_b64:
            print_err("Corrupted vault: missing salt.")
            sys.exit(1)
        salt = base64.b64decode(salt_b64)

        if not vault_exists:
            # We already have the key from initialization
            pass
        else:
            m_pw = getpass.getpass("Enter Master Password: ")
            key = vault.derive_key(m_pw, salt)
            
            # Verify master password
            verifier_block = vault_data.get("verifier")
            if not verifier_block:
                print_err("Corrupted vault: missing verifier block.")
                sys.exit(1)

            try:
                decrypted_verifier = vault.decrypt_data(key, verifier_block)
                if decrypted_verifier.get("marker") != "VAULT_VERIFIER":
                    raise vault.DecryptionError()
                
                # Successful verification -> Reset lockout
                if lockout_data.get("failed_attempts", 0) > 0:
                    vault_data["lockout"] = lockout.reset_lockout()
                    vault.atomic_write(vault_file, vault_data)
            except vault.DecryptionError:
                # Record failure
                updated_lockout = lockout.record_failure(lockout_data)
                vault_data["lockout"] = updated_lockout
                vault.atomic_write(vault_file, vault_data)
                
                # Check if this failure locked the vault
                is_locked, remaining = lockout.check_lockout(updated_lockout)
                if is_locked:
                    print_err(f"Incorrect master password. Vault is now locked for {remaining} seconds.")
                else:
                    attempts_left = 5 - updated_lockout["failed_attempts"]
                    print_err(f"Incorrect master password. {attempts_left} attempts remaining before lockout.")
                sys.exit(1)

        # 4. Route to command handler
        if args.command == "add":
            handle_add(args, vault_file, key, vault_data)
        elif args.command == "get":
            handle_get(args, key, vault_data)
        elif args.command == "list":
            handle_list(key, vault_data)
        elif args.command == "delete":
            handle_delete(args, vault_file, key, vault_data)
        elif args.command == "change-master":
            handle_change_master(vault_file, key, vault_data)

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
        sys.exit(1)
    except Exception as e:
        print_err(f"An unexpected error occurred: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
