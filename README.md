# Secure CLI Password Manager

A secure, offline, command-line password manager written in Python. It stores your credentials in an encrypted JSON file (`vault.json`) using industry-standard **AES-256-GCM** authenticated encryption and derives cryptographic keys using **PBKDF2-HMAC-SHA256**.

This tool is designed to keep your credentials safe at rest, validate inputs, prevent file corruption via atomic writes, and defend against brute-force attacks locally.

---

## Features

- 🔐 **Strong Encryption**: Credentials are encrypted with **AES-256-GCM** (via `cryptography.hazmat`).
- 🔑 **Secure Key Derivation**: Derives the 256-bit key from a master password using **PBKDF2-HMAC-SHA256** with **480,000 iterations** and a unique salt.
- 🧱 **Brute-Force Protection**: Locks the vault locally using an exponential backoff lockout mechanism after 5 failed attempts (starts at 30 seconds, doubling with every subsequent failure).
- 💾 **Data Integrity & Atomic Writes**: Protects against database corruption or interrupted writes by writing to a temporary file first and renaming it atomically.
- 🌐 **Input Validation**: Sanitizes and validates website formats (URLs, domains, IPs, and localhost) and ensures no empty inputs are stored.
- 🚪 **Zero Plaintext Storage**: All sensitive fields (usernames and passwords) are encrypted before writing to disk. The master password is never stored on disk.
- ⚙️ **CLI and Subcommands**: Direct command routing using `argparse` with interactive, hidden input prompts using the standard `getpass` library.

---

## File Structure

```text
secure-vault/
├── pm.py              # Main entry point and CLI router
├── vault.py           # Core cryptographic operations & atomic storage utilities
├── lockout.py         # Brute-force lockout and backoff implementation
├── validation.py      # Input validation logic (websites, usernames)
├── test_vault.py      # Comprehensive unit tests
├── requirements.txt   # Project dependencies
└── README.md          # Project documentation
```

---

## Installation

1. **Clone the repository** (or download the directory):
   ```bash
   git clone https://github.com/yourusername/secure-vault.git
   cd secure-vault
   ```

2. **Install dependencies**:
   Make sure you have Python 3.8+ installed. Install the required `cryptography` library:
   ```bash
   pip install -r requirements.txt
   ```

---

## Usage

By default, the application uses `vault.json` in the current directory as the password vault. You can override the path using the `-f` / `--file` option on any subcommand (e.g., `python pm.py -f my_vault.json list`).

### 1. Initialize & Store Credentials (`add`)
To add a new entry (and initialize the vault if running for the first time):
```bash
python pm.py add google.com -u pratham@gmail.com
```
*Note: You will be securely prompted for your master password (and confirmation if initializing) and the account password. Passwords are typed invisibly.*

If you don't supply arguments, the CLI will prompt you interactively:
```bash
python pm.py add
```

### 2. Retrieve Credentials (`get`)
To look up username and password for a site:
```bash
python pm.py get google.com
```
*Note: This will prompt for your master password, verify it, and then decrypt and print the credentials.*

### 3. List All Websites (`list`)
To list all sites currently stored in your vault (requires master password authentication):
```bash
python pm.py list
```

### 4. Delete an Entry (`delete`)
To remove a website entry from the vault:
```bash
python pm.py delete google.com
```
*Note: Requires master password authentication and asks for a final deletion confirmation (`y/N`).*

### 5. Change Master Password (`change-master`)
To rotate your master password, re-encrypting the vault verifier and all stored entries with a new key and salt:
```bash
python pm.py change-master
```
*Note: Requires entering your current master password first, followed by entering and confirming the new master password.*

---

## Security Specifications

### Cryptographic Workflow

```mermaid
graph TD
    A[Master Password] -->|PBKDF2-HMAC-SHA256| B(Derived Key)
    C[Random Salt] --> B
    B --> D[AES-256-GCM]
    E[Plaintext Data] --> D
    F[Random Nonce] --> D
    D -->|Encryption| G(Ciphertext + Auth Tag)
```

1. **Vault Initialization**:
   - Creates a 16-byte random salt.
   - Derives a 32-byte key using PBKDF2 with SHA-256, 480,000 iterations.
   - Encrypts a static marker string (`{"marker": "VAULT_VERIFIER"}`) using AES-256-GCM and stores it in the `verifier` block.
2. **Master Password Verification**:
   - The user inputs the master password.
   - The program reads the salt, derives the candidate key, and attempts to decrypt the `verifier` block.
   - If the decrypted block does not match the expected marker (or if GCM integrity tag verification fails), authentication fails.
3. **Lockout Protection**:
   - The vault structure includes a cleartext metadata section `lockout` indicating the number of consecutive failed attempts.
   - On the 5th failed attempt, the vault sets a lockout timestamp. The backoff duration is computed as `30 * 2^(failed_attempts - 5)` seconds, up to a maximum of 24 hours.
   - The program checks the lockout state before prompting for credentials, rejecting access immediately if the lockout period hasn't elapsed.
4. **Data Isolation**:
   - Every website entry is encrypted separately with its own random 12-byte nonce.
   - Decryption failures or database tampering are caught immediately by the GCM authentication tag validation.

---

## Verification & Testing

To run the automated test suite locally:
```bash
python -m unittest test_vault.py
```
This tests input validation, key derivation, AES-GCM encryption/decryption, tampered data detection, lockout trigger/backoff, and atomic writing.
