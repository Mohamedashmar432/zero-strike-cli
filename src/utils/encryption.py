from __future__ import annotations

import keyring
from cryptography.fernet import Fernet

_SERVICE_NAME = "zero-strike"
_USERNAME = "fernet-key"


class EncryptionService:
    def __init__(self) -> None:
        self._fernet: Fernet | None = None

    def _get_or_create_key(self) -> bytes:
        stored = keyring.get_password(_SERVICE_NAME, _USERNAME)
        if stored:
            return stored.encode()

        key = Fernet.generate_key()
        keyring.set_password(_SERVICE_NAME, _USERNAME, key.decode())
        return key

    def _get_fernet(self) -> Fernet:
        if self._fernet is None:
            self._fernet = Fernet(self._get_or_create_key())
        return self._fernet

    def encrypt(self, plaintext: str) -> str:
        return self._get_fernet().encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        return self._get_fernet().decrypt(token.encode()).decode()
