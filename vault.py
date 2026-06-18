import os
import json
import base64
import gc
import tempfile
from typing import Dict, Any, Tuple
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

class DecryptionError(Exception):
    """Raised when decryption or integrity verification fails."""
    pass

class VaultLockedError(Exception):
    """Raised when the vault is currently locked out."""
    pass

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derives a 256-bit key from the master password and salt using PBKDF2-HMAC-SHA256.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000
    )
    return kdf.derive(password.encode('utf-8'))

def encrypt_data(key: bytes, data: dict) -> dict:
    """
    Encrypts a dictionary with AES-256-GCM.
    Returns a dict with base64 encoded nonce and ciphertext.
    """
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    plaintext = json.dumps(data).encode('utf-8')
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    
    return {
        "nonce": base64.b64encode(nonce).decode('utf-8'),
        "ciphertext": base64.b64encode(ciphertext).decode('utf-8')
    }

def decrypt_data(key: bytes, enc_payload: dict) -> dict:
    """
    Decrypts a payload with AES-256-GCM.
    Raises DecryptionError on failure.
    """
    try:
        aesgcm = AESGCM(key)
        nonce = base64.b64decode(enc_payload["nonce"])
        ciphertext = base64.b64decode(enc_payload["ciphertext"])
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return json.loads(plaintext.decode('utf-8'))
    except (InvalidTag, KeyError, ValueError, json.JSONDecodeError) as e:
        raise DecryptionError("Decryption failed. The master password may be incorrect or the data has been tampered with.") from e

def atomic_write(filepath: str, data: dict) -> None:
    """
    Atomically writes the data dictionary to filepath using a temporary file.
    """
    filepath_abs = os.path.abspath(filepath)
    dirname = os.path.dirname(filepath_abs) or "."
    os.makedirs(dirname, exist_ok=True)
    
    fd, temp_path = tempfile.mkstemp(dir=dirname, prefix=".vault_", suffix=".tmp", text=False)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_path, filepath_abs)
    except Exception as e:
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except Exception:
                pass
        raise e

def clear_sensitive_key(key: bytearray) -> None:
    """
    Safely zeros out a bytearray.
    """
    if isinstance(key, bytearray):
        for i in range(len(key)):
            key[i] = 0
    gc.collect()
