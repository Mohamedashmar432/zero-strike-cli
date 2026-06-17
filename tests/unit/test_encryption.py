from unittest.mock import patch

import pytest

from src.utils.encryption import EncryptionService


def test_round_trip_encrypt_decrypt():
    enc = EncryptionService()
    with patch("keyring.get_password", return_value=None), \
         patch("keyring.set_password"):
        token = enc.encrypt("my-secret-api-key")
        assert token != "my-secret-api-key"
        recovered = enc.decrypt(token)
        assert recovered == "my-secret-api-key"


def test_different_plaintexts_produce_different_tokens():
    enc = EncryptionService()
    with patch("keyring.get_password", return_value=None), \
         patch("keyring.set_password"):
        t1 = enc.encrypt("key-one")
        t2 = enc.encrypt("key-two")
        assert t1 != t2


def test_existing_keyring_key_is_reused():
    from cryptography.fernet import Fernet
    existing_key = Fernet.generate_key().decode()

    enc = EncryptionService()
    with patch("keyring.get_password", return_value=existing_key) as mock_get, \
         patch("keyring.set_password") as mock_set:
        enc.encrypt("test")
        mock_get.assert_called_once()
        mock_set.assert_not_called()  # no new key generated


def test_new_key_stored_in_keyring_when_not_found():
    enc = EncryptionService()
    with patch("keyring.get_password", return_value=None), \
         patch("keyring.set_password") as mock_set:
        enc.encrypt("test")
        mock_set.assert_called_once()
