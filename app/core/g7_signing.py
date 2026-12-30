import base64
import binascii
import hashlib
import json
import os
import secrets

from fastapi import HTTPException

from app.core.logger import logger


def _require_nonempty_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is missing")
    return value


def load_g7_signing_public_key() -> dict:
    try:
        publisher = _require_nonempty_env("G7_SIGNING_PUBLISHER")
        brand = _require_nonempty_env("G7_SIGNING_BRAND")
        website = _require_nonempty_env("G7_SIGNING_WEBSITE")
        label = _require_nonempty_env("G7_SIGNING_LABEL")
        vendors = json.loads(_require_nonempty_env("G7_SIGNING_VENDORS"))
        algorithm = _require_nonempty_env("G7_SIGNING_ALGORITHM")
        digest = _require_nonempty_env("G7_SIGNING_DIGEST")
        key_id = _require_nonempty_env("G7_SIGNING_KEY_ID")
        public_key = _require_nonempty_env("G7_SIGNING_PUBLIC_KEY")
        status = _require_nonempty_env("G7_SIGNING_STATUS")
        created_at = _require_nonempty_env("G7_SIGNING_CREATED_AT")

        if label != "glitter-gim":
            raise ValueError("Invalid signer label")

        if vendors != ["glitter"]:
            raise ValueError("Invalid signing vendors")

        if algorithm != "ed25519" or digest != "sha256":
            raise ValueError("Invalid signing algorithm")

        if status not in ("active", "retired", "revoked"):
            raise ValueError("Invalid signing key status")

        raw_key = base64.b64decode(public_key, validate=True)

        if len(raw_key) != 32:
            raise ValueError("Invalid Ed25519 public key length")

        if base64.b64encode(raw_key).decode("ascii") != public_key:
            raise ValueError("Invalid public key encoding")

        expected_key_id = (
            f"{label.lower()}:{hashlib.sha256(raw_key).hexdigest()[:16]}"
        )

        if not secrets.compare_digest(key_id, expected_key_id):
            raise ValueError("Signing key ID mismatch")

        return {
            "format": "glitter-g7-public-key",
            "version": 1,
            "publisher": publisher,
            "brand": brand,
            "website": website,
            "label": label,
            "vendors": vendors,
            "algorithm": algorithm,
            "digest": digest,
            "key_id": key_id,
            "public_key": public_key,
            "status": status,
            "created_at": created_at,
        }

    except (RuntimeError, ValueError, TypeError, binascii.Error):
        logger.error("g7_signing_public_key_configuration_invalid")
        raise HTTPException(
            status_code=503,
            detail="Signing public key unavailable",
        ) from None
