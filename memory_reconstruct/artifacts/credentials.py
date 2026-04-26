"""
Credential artifact extractor.

Extracts NTLM hashes (SAM), LSA secrets, and cached domain credentials.

SECURITY NOTICE
---------------
This module is gated behind config.extract_credentials = True, which requires
the --credentials flag on the CLI.  Output is encrypted with AES-256-GCM
using a key derived from a user-supplied password (scrypt KDF).

Do not run this module without explicit case authorisation.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, cast

from .base import ArtifactExtractor

logger = logging.getLogger(__name__)

_SCRYPT_N = 2**17   # CPU/memory cost
_SCRYPT_R = 8
_SCRYPT_P = 1


class CredentialExtractor(ArtifactExtractor):
    name = "credentials"
    description = "NTLM hashes, LSA secrets, cached credentials (encrypted output)"

    def __init__(self, *args: Any, password: str = "", **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._password = password

    def run(self) -> list[dict[str, Any]]:
        if not self.config.extract_credentials:
            logger.info("Credential extraction disabled; skipping")
            return []

        results: list[dict[str, Any]] = []
        results.extend(self._collect_hashdump())
        results.extend(self._collect_lsadump())
        results.extend(self._collect_cachedump())

        self._results = results
        return results

    def dump(self, output_dir: Path) -> Path:
        """Override: write to an AES-256-GCM encrypted file instead of plaintext JSON."""
        if not self._results:
            return output_dir / f"{self.name}.json"

        output_dir.mkdir(parents=True, exist_ok=True)
        creds_dir = self.config.credentials_dir()
        creds_dir.mkdir(parents=True, exist_ok=True)
        enc_path = creds_dir / "credentials.enc"

        plaintext = json.dumps(
            {
                "module": self.name,
                "count": len(self._results),
                "results": self._results,
            },
            indent=2,
            default=str,
        ).encode()

        ciphertext = _encrypt(plaintext, self._password)
        enc_path.write_bytes(ciphertext)
        logger.info("Credentials written (encrypted) to %s", enc_path)

        # Write a plaintext stub so the report knows credentials were captured
        stub_path = output_dir / f"{self.name}.json"
        stub: dict[str, Any] = {
            "module": self.name,
            "description": self.description,
            "count": len(self._results),
            "errors": self._errors,
            "note": (
                f"Credential data is encrypted. "
                f"Decrypt with: memrecon decrypt-creds {enc_path}"
            ),
            "results": [],
        }
        with stub_path.open("w", encoding="utf-8") as fh:
            json.dump(stub, fh, indent=2)

        return stub_path

    # ---------------------------------------------------------------- helpers

    def _collect_hashdump(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows import hashdump
            rows = self._safe_plugin(hashdump.Hashdump)
        except ImportError:
            return []
        return [
            {
                "type": "ntlm",
                "username": r.get("Username") or r.get("User"),
                "rid": r.get("RID") or r.get("Rid"),
                "lm_hash": r.get("LMHash") or r.get("LM"),
                "ntlm_hash": r.get("NTHash") or r.get("NT"),
            }
            for r in rows
        ]

    def _collect_lsadump(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows import lsadump
            rows = self._safe_plugin(lsadump.LsaDump)
        except ImportError:
            return []
        return [
            {
                "type": "lsa_secret",
                "key": r.get("Key") or r.get("Name"),
                "value": r.get("Value") or r.get("Data"),
            }
            for r in rows
        ]

    def _collect_cachedump(self) -> list[dict[str, Any]]:
        try:
            from volatility3.plugins.windows import cachedump
            rows = self._safe_plugin(cachedump.Cachedump)
        except ImportError:
            return []
        return [
            {
                "type": "cached_credential",
                "username": r.get("Username"),
                "domain": r.get("Domain"),
                "hash": r.get("Hash"),
            }
            for r in rows
        ]


# ------------------------------------------------------------------ encryption

def _encrypt(plaintext: bytes, password: str) -> bytes:
    """AES-256-GCM encrypt with scrypt-derived key.  Layout: salt|nonce|tag|ciphertext."""
    from Crypto.Cipher import AES
    from Crypto.Protocol.KDF import scrypt
    from Crypto.Random import get_random_bytes

    salt = get_random_bytes(32)
    key = scrypt(password.encode(), salt, 32, N=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cast(bytes, salt + nonce + tag + ciphertext)


def decrypt_credentials(enc_path: Path, password: str) -> dict[str, Any]:
    """Decrypt a credentials.enc file and return the parsed JSON dict."""
    from Crypto.Cipher import AES
    from Crypto.Protocol.KDF import scrypt

    raw = enc_path.read_bytes()
    salt = raw[:32]
    nonce = raw[32:44]
    tag = raw[44:60]
    ciphertext = raw[60:]

    key = scrypt(password.encode(), salt, 32, N=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return cast(dict[str, Any], json.loads(plaintext))
