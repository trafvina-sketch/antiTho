"""AES-256-GCM field encryption with Windows DPAPI master key protection."""
from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENC_PREFIX = "enc:v1:"


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(raw: bytes) -> bytes | None:
    if os.name != "nt":
        return None
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = _DataBlob(len(raw), buf)
        out_blob = _DataBlob()
        if not crypt32.CryptProtectData(ctypes.byref(in_blob), "AI-AntiDetect-OS", None, None, None, 0, ctypes.byref(out_blob)):
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return None


def _dpapi_unprotect(protected: bytes) -> bytes | None:
    if os.name != "nt":
        return None
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(protected, len(protected))
        in_blob = _DataBlob(len(protected), buf)
        out_blob = _DataBlob()
        if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return None


class SecretBox:
    """Encrypts sensitive fields (proxy passwords, API keys, cookie backups) using AES-256-GCM."""

    def __init__(self, key_path: Path | None = None, raw_key: bytes | None = None) -> None:
        if raw_key is not None:
            if len(raw_key) != 32:
                raise ValueError("raw_key must be 32 bytes")
            self._key = raw_key
        else:
            self._key = self._load_or_create_key(key_path)
        self._aes = AESGCM(self._key)

    @staticmethod
    def _load_or_create_key(key_path: Path | None) -> bytes:
        env_b64 = os.environ.get("AI_ANTIDETECT_MASTER_KEY", "").strip()
        if env_b64:
            decoded = base64.urlsafe_b64decode(env_b64)
            if len(decoded) == 32:
                return decoded

        if key_path is None:
            return os.urandom(32)

        key_path.parent.mkdir(parents=True, exist_ok=True)
        if key_path.is_file():
            blob = key_path.read_bytes()
            if blob.startswith(b"DPAPI:"):
                unp = _dpapi_unprotect(blob[6:])
                if unp and len(unp) == 32:
                    return unp
            elif blob.startswith(b"RAW:"):
                raw = base64.b64decode(blob[4:])
                if len(raw) == 32:
                    return raw

        new_key = os.urandom(32)
        dpapi = _dpapi_protect(new_key)
        if dpapi is not None:
            key_path.write_bytes(b"DPAPI:" + dpapi)
        else:
            key_path.write_bytes(b"RAW:" + base64.b64encode(new_key))
        return new_key

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        if plaintext.startswith(ENC_PREFIX):
            return plaintext
        nonce = os.urandom(12)
        ct = self._aes.encrypt(nonce, plaintext.encode("utf-8"), None)
        return ENC_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")

    def decrypt(self, token: str) -> str:
        if not token:
            return ""
        if not token.startswith(ENC_PREFIX):
            return token
        raw = base64.urlsafe_b64decode(token[len(ENC_PREFIX):].encode("ascii"))
        nonce, ct = raw[:12], raw[12:]
        return self._aes.decrypt(nonce, ct, None).decode("utf-8")

    def encrypt_bytes(self, data: bytes) -> bytes:
        nonce = os.urandom(12)
        return b"ADENC1" + nonce + self._aes.encrypt(nonce, data, None)

    def decrypt_bytes(self, blob: bytes) -> bytes:
        if not blob.startswith(b"ADENC1"):
            raise ValueError("Invalid encrypted archive header")
        nonce, ct = blob[6:18], blob[18:]
        return self._aes.decrypt(nonce, ct, None)
