"""Microsoft Entra ID token validation, tenant configuration and the email rule.

Every rejection must be a 401 (or a 503 for an unreachable dependency), never
a sign-in. Tokens are real RS256 JWTs signed with local keys; see
src/tests/fixtures/microsoft.py.
"""

import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException

from src.services.auth import microsoft as ms
from src.tests.fixtures.microsoft import (
    CLIENT_ID,
    OID,
    OTHER_TENANT_ID,
    TENANT_ID,
    ms_omit,
    new_raw_nonce,
)


def _cfg(**kw):
    base = dict(
        client_id=CLIENT_ID,
        tenant=TENANT_ID,
        allowed_tenants=frozenset({TENANT_ID}),
        verified_email_domains=frozenset(),
    )
    base.update(kw)
    return ms.MicrosoftConfig(**base)


async def _expect_401(token, nonce, code=None):
    with pytest.raises(HTTPException) as exc:
        await ms.verify_microsoft_id_token(token, nonce)
    assert exc.value.status_code == 401
    if code:
        assert exc.value.detail["code"] == code
    return exc.value


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


class TestConfig:
    @pytest.fixture(autouse=True)
    def _clean(self, monkeypatch):
        for name in (
            "LEARNHOUSE_MICROSOFT_CLIENT_ID",
            "LEARNHOUSE_MICROSOFT_TENANT_ID",
            "LEARNHOUSE_MICROSOFT_ALLOWED_TENANTS",
            "LEARNHOUSE_MICROSOFT_VERIFIED_EMAIL_DOMAINS",
        ):
            monkeypatch.delenv(name, raising=False)

    def test_unset_is_off(self, monkeypatch):
        assert ms.get_microsoft_config() is None
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_CLIENT_ID", CLIENT_ID)
        assert ms.get_microsoft_config() is None  # tenant still missing

    def test_tenant_guid_is_single_tenant(self, monkeypatch):
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_CLIENT_ID", CLIENT_ID)
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_TENANT_ID", TENANT_ID.upper())
        cfg = ms.get_microsoft_config()
        assert cfg.allowed_tenants == frozenset({TENANT_ID})

    @pytest.mark.parametrize("alias", ["common", "organizations", "consumers", "Common"])
    def test_multi_tenant_alias_refused_without_allow_list(self, monkeypatch, alias):
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_CLIENT_ID", CLIENT_ID)
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_TENANT_ID", alias)
        assert ms.get_microsoft_config() is None

    def test_multi_tenant_alias_with_explicit_allow_list(self, monkeypatch):
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_CLIENT_ID", CLIENT_ID)
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_TENANT_ID", "organizations")
        monkeypatch.setenv(
            "LEARNHOUSE_MICROSOFT_ALLOWED_TENANTS", f" {TENANT_ID} , {OTHER_TENANT_ID.upper()}"
        )
        cfg = ms.get_microsoft_config()
        assert cfg.tenant == "organizations"
        assert cfg.allowed_tenants == frozenset({TENANT_ID, OTHER_TENANT_ID})

    @pytest.mark.parametrize("allow_list", ["*", "contoso.com", f"{TENANT_ID},*"])
    def test_allow_list_must_be_guids(self, monkeypatch, allow_list):
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_CLIENT_ID", CLIENT_ID)
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_TENANT_ID", "common")
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_ALLOWED_TENANTS", allow_list)
        assert ms.get_microsoft_config() is None

    def test_domain_name_tenant_refused(self, monkeypatch):
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_CLIENT_ID", CLIENT_ID)
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_TENANT_ID", "contoso.onmicrosoft.com")
        assert ms.get_microsoft_config() is None

    def test_allow_list_cannot_widen_a_pinned_tenant(self, monkeypatch):
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_CLIENT_ID", CLIENT_ID)
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_TENANT_ID", TENANT_ID)
        monkeypatch.setenv("LEARNHOUSE_MICROSOFT_ALLOWED_TENANTS", OTHER_TENANT_ID)
        assert ms.get_microsoft_config().allowed_tenants == frozenset({TENANT_ID})


# ---------------------------------------------------------------------------
# Token validation
# ---------------------------------------------------------------------------


class TestTokenValidation:
    async def test_valid_token(self, entra):
        nonce = new_raw_nonce()
        identity = await ms.verify_microsoft_id_token(entra.token(nonce), nonce)
        assert identity.tenant_id == TENANT_ID
        assert identity.object_id == OID
        assert identity.email == "staff.member@example.com"
        assert identity.is_guest is False
        assert (identity.given_name, identity.family_name) == ("Sam", "Member")

    async def test_not_configured(self, entra, monkeypatch):
        monkeypatch.delenv("LEARNHOUSE_MICROSOFT_TENANT_ID")
        nonce = new_raw_nonce()
        await _expect_401(entra.token(nonce), nonce, "MICROSOFT_NOT_CONFIGURED")

    async def test_wrong_tenant_is_refused_before_any_key_fetch(self, entra):
        nonce = new_raw_nonce()
        token = entra.token(
            nonce,
            tid=OTHER_TENANT_ID,
            iss=f"https://login.microsoftonline.com/{OTHER_TENANT_ID}/v2.0",
        )
        await _expect_401(token, nonce, "MICROSOFT_TENANT_NOT_ALLOWED")
        entra.fetch.assert_not_awaited()

    async def test_issuer_must_name_the_tokens_tenant(self, entra):
        nonce = new_raw_nonce()
        token = entra.token(nonce, iss=f"https://login.microsoftonline.com/{OTHER_TENANT_ID}/v2.0")
        await _expect_401(token, nonce)

    async def test_v1_token_is_refused(self, entra):
        nonce = new_raw_nonce()
        token = entra.token(nonce, iss=f"https://sts.windows.net/{TENANT_ID}/", ver="1.0")
        await _expect_401(token, nonce)

    async def test_wrong_audience(self, entra):
        nonce = new_raw_nonce()
        await _expect_401(entra.token(nonce, aud="some-other-app"), nonce)

    async def test_expired(self, entra):
        nonce = new_raw_nonce()
        now = int(time.time())
        token = entra.token(nonce, iat=now - 7200, nbf=now - 7200, exp=now - 300)
        await _expect_401(token, nonce, "MICROSOFT_TOKEN_EXPIRED")

    async def test_expiry_within_leeway_is_accepted(self, entra):
        nonce = new_raw_nonce()
        now = int(time.time())
        token = entra.token(nonce, iat=now - 3600, nbf=now - 3600, exp=now - 20)
        await ms.verify_microsoft_id_token(token, nonce)

    async def test_not_yet_valid(self, entra):
        nonce = new_raw_nonce()
        now = int(time.time())
        token = entra.token(nonce, iat=now, nbf=now + 600, exp=now + 3600)
        await _expect_401(token, nonce)

    @pytest.mark.parametrize("claim", ["exp", "nbf", "oid", "tid", "nonce"])
    async def test_required_claims(self, entra, claim):
        nonce = new_raw_nonce()
        await _expect_401(entra.token(nonce, **{claim: ms_omit}), nonce)

    async def test_bad_signature(self, entra):
        nonce = new_raw_nonce()
        impostor = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        await _expect_401(entra.token(nonce, signing_key=impostor), nonce)

    async def test_tampered_payload(self, entra):
        nonce = new_raw_nonce()
        header, payload, sig = entra.token(nonce).split(".")
        forged = jwt.utils.base64url_encode(
            jwt.utils.base64url_decode(payload).replace(OID.encode(), b"ffffffff-1b1b-2c2c-3d3d-4e4e4e4e4e4e")
        ).decode()
        await _expect_401(f"{header}.{forged}.{sig}", nonce)

    async def test_symmetric_and_none_algorithms_refused(self, entra):
        nonce = new_raw_nonce()
        claims = entra.claims(nonce)
        hs = jwt.encode(claims, CLIENT_ID * 2, algorithm="HS256", headers={"kid": "key-1"})
        await _expect_401(hs, nonce)
        unsigned = jwt.encode(claims, None, algorithm="none", headers={"kid": "key-1"})
        await _expect_401(unsigned, nonce)

    async def test_malformed_token(self, entra):
        await _expect_401("not-a-jwt", new_raw_nonce())


class TestSigningKeys:
    async def test_keys_are_cached(self, entra):
        for _ in range(3):
            nonce = new_raw_nonce()
            await ms.verify_microsoft_id_token(entra.token(nonce), nonce)
        assert entra.fetch.await_count == 1

    async def test_unknown_kid_refetches_then_rejects_and_is_rate_limited(self, entra):
        nonce = new_raw_nonce()
        await ms.verify_microsoft_id_token(entra.token(nonce), nonce)  # primes the cache
        ms._jwks._fetched_at[TENANT_ID] -= ms.JWKS_MIN_REFETCH_SECONDS + 1

        stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nonce = new_raw_nonce()
        token = entra.token(nonce, kid="never-published", signing_key=stranger)
        await _expect_401(token, nonce)
        assert entra.fetch.await_count == 2  # refetched once for the unknown kid

        # A burst of unknown kids right after cannot force more fetches.
        await _expect_401(token, nonce)
        assert entra.fetch.await_count == 2

    async def test_key_rollover_is_picked_up_on_unknown_kid(self, entra):
        nonce = new_raw_nonce()
        await ms.verify_microsoft_id_token(entra.token(nonce), nonce)
        ms._jwks._fetched_at[TENANT_ID] -= ms.JWKS_MIN_REFETCH_SECONDS + 1

        entra.rotate_to("key-2")
        nonce = new_raw_nonce()
        identity = await ms.verify_microsoft_id_token(entra.token(nonce, kid="key-2"), nonce)
        assert identity.object_id == OID
        assert entra.fetch.await_count == 2

    async def test_stale_key_set_is_refreshed(self, entra):
        nonce = new_raw_nonce()
        await ms.verify_microsoft_id_token(entra.token(nonce), nonce)
        ms._jwks._fetched_at[TENANT_ID] -= ms.JWKS_TTL_SECONDS + 1
        nonce = new_raw_nonce()
        await ms.verify_microsoft_id_token(entra.token(nonce), nonce)
        assert entra.fetch.await_count == 2

    async def test_unreachable_jwks_is_503(self, entra):
        entra.fetch.side_effect = httpx.ConnectError("down")
        nonce = new_raw_nonce()
        with pytest.raises(HTTPException) as exc:
            await ms.verify_microsoft_id_token(entra.token(nonce), nonce)
        assert exc.value.status_code == 503

    async def test_cached_keys_survive_a_jwks_outage(self, entra):
        nonce = new_raw_nonce()
        await ms.verify_microsoft_id_token(entra.token(nonce), nonce)
        ms._jwks._fetched_at[TENANT_ID] -= ms.JWKS_TTL_SECONDS + 1
        entra.fetch.side_effect = httpx.ConnectError("down")
        nonce = new_raw_nonce()
        await ms.verify_microsoft_id_token(entra.token(nonce), nonce)


class TestNonce:
    async def test_nonce_mismatch(self, entra):
        token = entra.token(new_raw_nonce())
        await _expect_401(token, new_raw_nonce(), "MICROSOFT_NONCE_MISMATCH")

    async def test_hashed_nonce_from_the_token_is_not_accepted_as_raw(self, entra):
        """The token only carries SHA-256(raw). Whoever holds a leaked token
        cannot present that value as the raw nonce."""
        nonce = new_raw_nonce()
        token = entra.token(nonce)
        await _expect_401(token, ms.hash_nonce(nonce), "MICROSOFT_NONCE_MISMATCH")

    @pytest.mark.parametrize("raw", ["", "short", None])
    async def test_missing_or_weak_raw_nonce(self, entra, raw):
        await _expect_401(entra.token("x" * 43), raw, "MICROSOFT_NONCE_MISMATCH")

    async def test_replay_is_refused(self, entra):
        nonce = new_raw_nonce()
        token = entra.token(nonce)
        await ms.verify_microsoft_id_token(token, nonce)
        await _expect_401(token, nonce, "MICROSOFT_TOKEN_REPLAYED")

    async def test_rejected_token_does_not_consume_the_nonce(self, entra):
        nonce = new_raw_nonce()
        await _expect_401(entra.token(nonce, aud="other"), nonce)
        assert entra.redis.store == {}

    async def test_replay_store_unavailable_fails_closed(self, entra, monkeypatch):
        monkeypatch.setattr(ms, "_redis", lambda: None)
        nonce = new_raw_nonce()
        with pytest.raises(HTTPException) as exc:
            await ms.verify_microsoft_id_token(entra.token(nonce), nonce)
        assert exc.value.status_code == 503


# ---------------------------------------------------------------------------
# Which email a token proves
# ---------------------------------------------------------------------------


def _claims(**kw):
    base = {"iss": f"https://login.microsoftonline.com/{TENANT_ID}/v2.0", "tid": TENANT_ID}
    base.update(kw)
    return base


class TestVerifiedEmail:
    def test_email_with_domain_owner_verified(self):
        assert ms.resolve_verified_email(_claims(email="A@Example.com", xms_edov=True), _cfg()) == "a@example.com"

    @pytest.mark.parametrize("value", ["true", "True", "1", 1])
    def test_xms_edov_string_and_int_true(self, value):
        assert ms.resolve_verified_email(_claims(email="a@example.com", xms_edov=value), _cfg())

    @pytest.mark.parametrize("value", [False, "false", "0", 0, None, "yes"])
    def test_xms_edov_false_is_final(self, value):
        # Even a domain the operator lists cannot override an explicit "not verified".
        cfg = _cfg(verified_email_domains=frozenset({"example.com"}))
        assert ms.resolve_verified_email(_claims(email="a@example.com", xms_edov=value), cfg) is None

    def test_missing_email(self):
        assert ms.resolve_verified_email(_claims(xms_edov=True), _cfg()) is None

    def test_preferred_username_is_never_used(self):
        cfg = _cfg(verified_email_domains=frozenset({"example.com"}))
        claims = _claims(preferred_username="a@example.com", upn="a@example.com")
        assert ms.resolve_verified_email(claims, cfg) is None

    def test_malformed_email(self):
        assert ms.resolve_verified_email(_claims(email="not an email", xms_edov=True), _cfg()) is None

    def test_fallback_domain_list_for_members(self):
        cfg = _cfg(verified_email_domains=frozenset({"example.com"}))
        assert ms.resolve_verified_email(_claims(email="A@example.com"), cfg) == "a@example.com"

    def test_fallback_needs_the_domain_listed(self):
        cfg = _cfg(verified_email_domains=frozenset({"example.com"}))
        assert ms.resolve_verified_email(_claims(email="a@elsewhere.com"), cfg) is None
        assert ms.resolve_verified_email(_claims(email="a@example.com"), _cfg()) is None

    @pytest.mark.parametrize(
        "guest_claims",
        [
            {"idp": "live.com"},
            {"idp": f"https://sts.windows.net/{OTHER_TENANT_ID}/"},
            {"acct": 1},
        ],
    )
    def test_fallback_never_applies_to_guests(self, guest_claims):
        cfg = _cfg(verified_email_domains=frozenset({"example.com"}))
        claims = _claims(email="a@example.com", **guest_claims)
        assert ms.is_guest_account(claims) is True
        assert ms.resolve_verified_email(claims, cfg) is None

    def test_member_idp_forms(self):
        assert ms.is_guest_account(_claims()) is False
        assert ms.is_guest_account(_claims(idp=f"https://sts.windows.net/{TENANT_ID}/")) is False
        assert ms.is_guest_account(_claims(acct=0, idp="live.com")) is False

    async def test_identity_carries_no_email_when_unverified(self, entra):
        nonce = new_raw_nonce()
        token = entra.token(nonce, xms_edov=False)
        identity = await ms.verify_microsoft_id_token(token, nonce)
        assert identity.email is None
