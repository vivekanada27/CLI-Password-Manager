import unittest
import os
import tempfile
import time
import base64
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import vault
import lockout
import validation

class TestValidation(unittest.TestCase):
    def test_validate_website_valid(self):
        self.assertEqual(validation.validate_website("google.com"), "google.com")
        self.assertEqual(validation.validate_website("https://google.com"), "https://google.com")
        self.assertEqual(validation.validate_website("http://sub.domain-name.co.uk:8080/path"), "http://sub.domain-name.co.uk:8080/path")
        self.assertEqual(validation.validate_website("192.168.1.1"), "192.168.1.1")
        self.assertEqual(validation.validate_website("localhost"), "localhost")

    def test_validate_website_invalid(self):
        with self.assertRaises(ValueError):
            validation.validate_website("")
        with self.assertRaises(ValueError):
            validation.validate_website("   ")
        with self.assertRaises(ValueError):
            validation.validate_website("ftp://google.com")
        with self.assertRaises(ValueError):
            validation.validate_website("not-a-domain")

    def test_validate_non_empty(self):
        self.assertEqual(validation.validate_non_empty("user123", "Username"), "user123")
        with self.assertRaises(ValueError):
            validation.validate_non_empty("", "Username")
        with self.assertRaises(ValueError):
            validation.validate_non_empty("   ", "Username")

class TestLockout(unittest.TestCase):
    def test_lockout_no_failure(self):
        data = {"failed_attempts": 0, "lockout_until": None}
        is_locked, rem = lockout.check_lockout(data)
        self.assertFalse(is_locked)
        self.assertEqual(rem, 0)

    def test_lockout_under_threshold(self):
        data = {"failed_attempts": 4, "lockout_until": None}
        is_locked, rem = lockout.check_lockout(data)
        self.assertFalse(is_locked)

    def test_lockout_triggered(self):
        data = lockout.record_failure({"failed_attempts": 4, "lockout_until": None})
        self.assertEqual(data["failed_attempts"], 5)
        self.assertIsNotNone(data["lockout_until"])
        
        is_locked, rem = lockout.check_lockout(data)
        self.assertTrue(is_locked)
        self.assertTrue(25 <= rem <= 30)

    def test_lockout_exponential_backoff(self):
        data = {"failed_attempts": 5, "lockout_until": None}
        data = lockout.record_failure(data)
        self.assertEqual(data["failed_attempts"], 6)
        is_locked, rem = lockout.check_lockout(data)
        self.assertTrue(55 <= rem <= 60)

    def test_lockout_reset(self):
        reset_data = lockout.reset_lockout()
        self.assertEqual(reset_data["failed_attempts"], 0)
        self.assertIsNone(reset_data["lockout_until"])

class TestCryptography(unittest.TestCase):
    def setUp(self):
        self.password = "MySecurePassword123!"
        self.salt = os.urandom(16)
        self.key = vault.derive_key(self.password, self.salt)
        self.data = {"username": "admin", "password": "supersecretpassword"}

    def test_key_derivation_consistency(self):
        key2 = vault.derive_key(self.password, self.salt)
        self.assertEqual(self.key, key2)

    def test_encrypt_decrypt(self):
        encrypted = vault.encrypt_data(self.key, self.data)
        self.assertIn("nonce", encrypted)
        self.assertIn("ciphertext", encrypted)
        
        decrypted = vault.decrypt_data(self.key, encrypted)
        self.assertEqual(decrypted, self.data)

    def test_decrypt_failure_wrong_key(self):
        wrong_key = vault.derive_key("WrongPassword", self.salt)
        encrypted = vault.encrypt_data(self.key, self.data)
        with self.assertRaises(vault.DecryptionError):
            vault.decrypt_data(wrong_key, encrypted)

    def test_decrypt_failure_tampered_ciphertext(self):
        encrypted = vault.encrypt_data(self.key, self.data)
        ct_bytes = bytearray(base64.b64decode(encrypted["ciphertext"]))
        ct_bytes[0] ^= 0x01
        encrypted["ciphertext"] = base64.b64encode(ct_bytes).decode('utf-8')
        
        with self.assertRaises(vault.DecryptionError):
            vault.decrypt_data(self.key, encrypted)

class TestStorage(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.filepath = os.path.join(self.temp_dir.name, "vault_test.json")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_atomic_write(self):
        data = {"test_key": "test_val"}
        vault.atomic_write(self.filepath, data)
        self.assertTrue(os.path.exists(self.filepath))
        
        with open(self.filepath, 'r') as f:
            read_data = json.load(f)
        self.assertEqual(read_data, data)

if __name__ == '__main__':
    unittest.main()
