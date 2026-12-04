"""A fake Microsoft identity platform for the Entra ID sign-in tests.

Mints real RS256 ID tokens with locally generated keys, serves them as the
tenant's JWKS through a patched ``_fetch_jwks``, and stands in for Redis in the
nonce replay store. Nothing here talks to the network.
"""

import secrets
import time
from typing import Dict, Optional
from unittest.mock import AsyncMock, patch

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from src.services.auth import microsoft as ms

TENANT_ID = "11111111-2222-3333-4444-555555555555"
OTHER_TENANT_ID = "99999999-8888-7777-6666-555555555555"
CLIENT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OID = "0a0a0a0a-1b1b-2c2c-3d3d-4e4e4e4e4e4e"
ISSUER = f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"


def new_raw_nonce() -> str:
    return secrets.token_urlsafe(32)


class FakeRedis:
    def __init__(self) -> None:
        self.store: Dict[str, str] = {}

    def set(self, key, value, nx=False, ex=None):
        if nx and key in self.store:
            return None
        self.store[key] = value
        return True


class FakeEntra:
    """Holds the tenant's current signing keys and mints tokens with them."""

    def __init__(self) -> None:
        self.keys: Dict[str, rsa.RSAPrivateKey] = {}
        self.add_key("key-1")
        self.fetch = AsyncMock(side_effect=self._serve)

    def add_key(self, kid: str) -> rsa.RSAPrivateKey:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.keys[kid] = key
        return key

    def rotate_to(self, kid: str) -> None:
        self.keys = {}
        self.add_key(kid)

    async def _serve(self, tenant_id: str):
        return {
            kid: jwt.PyJWK(
                {
                    **jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True),
                    "kid": kid,
                    "use": "sig",
                },
                algorithm="RS256",
            )
            for kid, key in self.keys.items()
        }

    def claims(self, raw_nonce: str, **overrides) -> dict:
        now = int(time.time())
        claims = {
            "aud": CLIENT_ID,
            "iss": ISSUER,
            "iat": now - 10,
            "nbf": now - 10,
            "exp": now + 3600,
            "tid": TENANT_ID,
            "oid": OID,
            "sub": "pairwise-subject",
            "ver": "2.0",
            "nonce": ms.hash_nonce(raw_nonce),
            "email": "Staff.Member@Example.com",
            "xms_edov": True,
            "given_name": "Sam",
            "family_name": "Member",
            "preferred_username": "sam@example.onmicrosoft.com",
        }
        for k, v in overrides.items():
            if v is ms_omit:
                claims.pop(k, None)
            else:
                claims[k] = v
        return claims

    def token(
        self,
        raw_nonce: str,
        *,
        kid: str = "key-1",
        signing_key: Optional[rsa.RSAPrivateKey] = None,
        **overrides,
    ) -> str:
        key = signing_key or self.keys[kid]
        return jwt.encode(
            self.claims(raw_nonce, **overrides), key, algorithm="RS256", headers={"kid": kid}
        )


class _Omit:
    pass


ms_omit = _Omit()


@pytest.fixture
def entra(monkeypatch):
    """Single-tenant Microsoft configuration plus a fake JWKS and replay store."""
    monkeypatch.setenv("LEARNHOUSE_MICROSOFT_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("LEARNHOUSE_MICROSOFT_TENANT_ID", TENANT_ID)
    monkeypatch.delenv("LEARNHOUSE_MICROSOFT_ALLOWED_TENANTS", raising=False)
    monkeypatch.delenv("LEARNHOUSE_MICROSOFT_VERIFIED_EMAIL_DOMAINS", raising=False)
    ms._jwks.clear()
    fake = FakeEntra()
    fake.redis = FakeRedis()
    with patch.object(ms, "_fetch_jwks", fake.fetch), patch.object(
        ms, "_redis", lambda: fake.redis
    ):
        yield fake
    ms._jwks.clear()
