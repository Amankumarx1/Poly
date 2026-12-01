"""
Credential Vault & Encryption Utilities for Poly.

Security architecture:
  • Dedicated 256-bit Vault Master Key stored in `.vault_key`, completely
    independent from Flask's session `SECRET_KEY`.
  • On Windows, `.vault_key`, `.secret_key`, and `.gateway_key` are sealed using
    Windows DPAPI (`CryptProtectData` bound to the current OS user), so copying
    database/dotfiles off the host or from another user cannot unlock secrets.
  • Database credentials (`api_key`, `cf_cookies`, `gateway_api_key`) use
    `enc::v2::` (Fernet AES-128-CBC + HMAC-SHA256 keyed from `.vault_key`), with
    seamless read/migration support for legacy `enc::v1::` rows.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import secrets
import sys
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

logger = logging.getLogger("crypto_utils")

BASE_DIR = Path(__file__).resolve().parent.parent


def _resolve_vault_key_file() -> Path:
    """Resolve `.vault_key` path, falling back to writable /tmp/poly on read-only filesystems."""
    primary = BASE_DIR / ".vault_key"
    if primary.exists():
        return primary
    if not (os.getenv("VERCEL") or os.getenv("VERCEL_ENV")) and os.access(BASE_DIR, os.W_OK):
        return primary
    data_dir = Path(os.getenv("POLY_DATA_DIR", "").strip() or (Path(os.getenv("TMPDIR", "/tmp")) / "poly"))
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / ".vault_key"


VAULT_KEY_FILE = _resolve_vault_key_file()

DPAPI_PREFIX = "dpapi::v1::"
ENC_PREFIX_V1 = "enc::v1::"
ENC_PREFIX_V2 = "enc::v2::"
ENC_PREFIX_V3 = "enc::v3::"
_BACKUP_MAGIC = b"POLYBK01"


# ──────────────────────────────────────────────────────────────────────────────
# Windows DPAPI Sealing (Current-User Scope)
# ──────────────────────────────────────────────────────────────────────────────

def _dpapi_supported() -> bool:
    return sys.platform == "win32"


def dpapi_seal(plaintext: str) -> str:
    """Protect a secret string with Windows DPAPI (CurrentUser scope) if available."""
    raw_bytes = (plaintext or "").encode("utf-8")
    if not raw_bytes:
        return ""
    if not _dpapi_supported():
        return plaintext
    try:
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(raw_bytes, len(raw_bytes))
        blob_in = DATA_BLOB(len(raw_bytes), buf)
        blob_out = DATA_BLOB()
        # flags=0 => CurrentUser scope only (other OS users cannot decrypt)
        if not crypt32.CryptProtectData(
            ctypes.byref(blob_in), "PersonalClaudeSecret", None, None, None, 0, ctypes.byref(blob_out)
        ):
            raise ctypes.WinError()
        try:
            protected = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            return DPAPI_PREFIX + base64.b64encode(protected).decode("ascii")
        finally:
            kernel32.LocalFree(blob_out.pbData)
    except Exception as exc:
        logger.warning("DPAPI seal failed, falling back to ACL-protected file: %s", exc)
        return plaintext


def dpapi_unseal(stored: str) -> str:
    """Unseal a Windows DPAPI-protected secret string; passes through non-DPAPI strings."""
    raw = (stored or "").strip()
    if not raw:
        return ""
    if not raw.startswith(DPAPI_PREFIX):
        return raw
    if not _dpapi_supported():
        logger.error("Cannot unseal Windows DPAPI secret on non-Windows platform.")
        return ""
    try:
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        enc_bytes = base64.b64decode(raw[len(DPAPI_PREFIX):].encode("ascii"))
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(enc_bytes, len(enc_bytes))
        blob_in = DATA_BLOB(len(enc_bytes), buf)
        blob_out = DATA_BLOB()
        if not crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
        ):
            raise ctypes.WinError()
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-8")
        finally:
            kernel32.LocalFree(blob_out.pbData)
    except Exception as exc:
        logger.error("DPAPI unseal failed: %s", exc)
        return ""


def restrict_file_permissions(path: Path) -> None:
    """Lock down permissions to owner-only (POSIX 0700 dirs / 0600 files; Windows icacls)."""
    try:
        if sys.platform != "win32":
            import stat
            mode = stat.S_IRWXU if path.is_dir() else (stat.S_IRUSR | stat.S_IWUSR)
            path.chmod(mode)
        else:
            import subprocess
            username = os.getenv("USERNAME", "").strip()
            if username and path.exists():
                subprocess.run(
                    [
                        "icacls",
                        str(path),
                        "/inheritance:r",
                        "/grant:r",
                        f"{username}:(F)",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    timeout=5,
                )
    except Exception:
        pass


def load_or_create_protected_key(path: Path, generator_fn, min_len: int = 32) -> str:
    """
    Read a secret key from `path` (unsealing DPAPI if sealed), transparently
    upgrading plaintext keyfiles to DPAPI-sealed on Windows, or generate a new one.
    """
    if path.exists():
        try:
            raw = path.read_text(encoding="utf-8").strip()
            if raw.startswith(DPAPI_PREFIX):
                unsealed = dpapi_unseal(raw)
                if unsealed and len(unsealed) >= min_len:
                    return unsealed
            elif raw and len(raw) >= min_len:
                # Transparently upgrade plaintext keyfile to DPAPI-sealed
                if _dpapi_supported():
                    sealed = dpapi_seal(raw)
                    if sealed.startswith(DPAPI_PREFIX):
                        path.write_text(sealed, encoding="utf-8")
                restrict_file_permissions(path)
                return raw
        except Exception:
            pass

    new_key = generator_fn()
    try:
        to_write = dpapi_seal(new_key) if _dpapi_supported() else new_key
        path.write_text(to_write, encoding="utf-8")
        restrict_file_permissions(path)
    except Exception:
        pass
    return new_key


# ──────────────────────────────────────────────────────────────────────────────
# Vault Master Key & Fernet Derivation
# ──────────────────────────────────────────────────────────────────────────────

_cached_vault_key: Optional[str] = None


def _get_vault_master_key() -> str:
    """Return the dedicated 256-bit Vault Master Key (never shared with Flask SECRET_KEY)."""
    global _cached_vault_key
    if _cached_vault_key:
        return _cached_vault_key
    env_vault = os.getenv("VAULT_MASTER_KEY", "").strip()
    if env_vault and len(env_vault) >= 32:
        _cached_vault_key = env_vault
        return _cached_vault_key
    _cached_vault_key = load_or_create_protected_key(
        VAULT_KEY_FILE,
        lambda: secrets.token_hex(32),
        min_len=32,
    )
    return _cached_vault_key


def _derive_fernet(secret_material: str) -> Fernet:
    digest = hashlib.sha256(secret_material.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def derive_hkdf_subkey(purpose: str, length: int = 32) -> bytes:
    """Derive a domain-separated cryptographic subkey via HKDF-SHA256 from the Vault Master Key."""
    ikm = _get_vault_master_key().encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=b"poly-workspace-hkdf-salt-v1",
        info=purpose.encode("utf-8"),
    )
    return hkdf.derive(ikm)


def _get_vault_fernet() -> Fernet:
    return _derive_fernet(_get_vault_master_key())


def _get_legacy_v1_fernets() -> list[Fernet]:
    """Candidate legacy v1 keys used only to migrate/decrypt older enc::v1:: rows."""
    from poly.config import Config

    candidates = []
    seen = set()
    for val in (
        getattr(Config, "SECRET_KEY", ""),
        getattr(Config, "LEGACY_FLASK_SECRET_KEY", ""),
        os.getenv("FLASK_SECRET_KEY", "").strip(),
    ):
        if val and val not in seen:
            seen.add(val)
            candidates.append(_derive_fernet(val))
    return candidates


def is_encrypted(value: str) -> bool:
    return bool(value and (value.startswith(ENC_PREFIX_V3) or value.startswith(ENC_PREFIX_V2) or value.startswith(ENC_PREFIX_V1)))


def is_v2_encrypted(value: str) -> bool:
    return bool(value and value.startswith(ENC_PREFIX_V2))


def is_v3_encrypted(value: str) -> bool:
    return bool(value and value.startswith(ENC_PREFIX_V3))


def _get_aesgcm_key() -> AESGCM:
    return AESGCM(derive_hkdf_subkey("poly-aesgcm-v3", 32))


def encrypt_secret(plaintext: str, aad: str = "global") -> str:
    """Encrypt a secret string using AES-256-GCM AEAD (`enc::v3::`) bound to context AAD."""
    raw = (plaintext or "").strip()
    if not raw:
        return ""
    if raw.startswith(ENC_PREFIX_V3):
        return raw
    if raw.startswith(ENC_PREFIX_V2) or raw.startswith(ENC_PREFIX_V1):
        plain = decrypt_secret(raw)
        if not plain:
            return raw
        raw = plain
    nonce = os.urandom(12)
    aad_bytes = (aad or "global").encode("utf-8")
    ct = _get_aesgcm_key().encrypt(nonce, raw.encode("utf-8"), aad_bytes)
    payload = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    return f"{ENC_PREFIX_V3}{payload}"


def decrypt_secret(stored: str, aad: str = "global") -> str:
    """Decrypt `enc::v3::` (AES-256-GCM with AAD check) or legacy v2/v1 secrets; fails closed on AAD mismatch."""
    raw = (stored or "").strip()
    if not raw:
        return ""
    if raw.startswith(ENC_PREFIX_V3):
        try:
            blob = base64.urlsafe_b64decode(raw[len(ENC_PREFIX_V3):].encode("ascii"))
            if len(blob) < 28:
                return ""
            nonce, ct = blob[:12], blob[12:]
            aad_bytes = (aad or "global").encode("utf-8")
            return _get_aesgcm_key().decrypt(nonce, ct, aad_bytes).decode("utf-8")
        except Exception:
            logger.error("Failed to decrypt enc::v3:: secret — vault key or AAD mismatch.")
            return ""
    if raw.startswith(ENC_PREFIX_V2):
        token_part = raw[len(ENC_PREFIX_V2):]
        try:
            return _get_vault_fernet().decrypt(token_part.encode("utf-8")).decode("utf-8")
        except InvalidToken:
            logger.error("Failed to decrypt enc::v2:: secret — vault key mismatch.")
            return ""
    if raw.startswith(ENC_PREFIX_V1):
        token_part = raw[len(ENC_PREFIX_V1):]
        for fernet in _get_legacy_v1_fernets():
            try:
                return fernet.decrypt(token_part.encode("utf-8")).decode("utf-8")
            except InvalidToken:
                continue
        logger.error("Failed to decrypt enc::v1:: secret with available keys.")
        return ""
    return raw


def encrypt_backup_bytes(raw_bytes: bytes, aad: str = "poly-backup-v1") -> bytes:
    """Encrypt database backup bytes with a domain-separated HKDF AES-256-GCM key."""
    nonce = os.urandom(12)
    key = derive_hkdf_subkey("poly-backup-aead-v1", 32)
    ct = AESGCM(key).encrypt(nonce, raw_bytes, aad.encode("utf-8"))
    return _BACKUP_MAGIC + nonce + ct


def decrypt_backup_bytes(enc_bytes: bytes, aad: str = "poly-backup-v1") -> bytes:
    """Decrypt a `.db.enc` AES-256-GCM database backup blob."""
    if not enc_bytes.startswith(_BACKUP_MAGIC) or len(enc_bytes) < len(_BACKUP_MAGIC) + 28:
        raise ValueError("Invalid encrypted backup format.")
    body = enc_bytes[len(_BACKUP_MAGIC):]
    nonce, ct = body[:12], body[12:]
    key = derive_hkdf_subkey("poly-backup-aead-v1", 32)
    return AESGCM(key).decrypt(nonce, ct, aad.encode("utf-8"))
