"""POST /api/v1/auth/oauth with provider=microsoft, end to end through the router.

Real ID tokens (local keys, fake JWKS) and a real SQLite DB, so the org policy,
invite gate, account linking and session provenance are exercised together.
Only the outbound side effects are stubbed: cookies, audit log, welcome email.
"""

import contextlib
import time
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import jwt
import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlmodel import select

from src.core.events.database import get_db_session
from src.db.organization_config import OrganizationConfig
from src.db.user_external_identities import UserExternalIdentity
from src.db.user_organizations import UserOrganization
from src.db.users import AnonymousUser, User, UserRead
from src.routers.auth import router as auth_router
from src.security.auth import (
    ALGORITHM,
    JWT_COOKIE_NAME,
    JWT_SECRET_KEY,
    create_access_token,
    decode_jwt,
    get_current_user,
)
from src.security.session_context import AMR_CLAIM, SORG_CLAIM
from src.tests.fixtures.microsoft import (
    OID,
    TENANT_ID,
    ms_omit,
    new_raw_nonce,
)

STAFF_EMAIL = "staff.member@example.com"


@pytest.fixture
def app(db):
    app = FastAPI()
    app.include_router(auth_router, prefix="/api/v1/auth")
    app.dependency_overrides[get_db_session] = lambda: db
    app.dependency_overrides[get_current_user] = lambda: AnonymousUser()
    yield app
    app.dependency_overrides.clear()


@pytest.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _org_config(db, org_id, *, signup_mode="inviteOnly", methods=None):
    security = {} if methods is None else {"allowed_auth_methods": methods}
    db.add(
        OrganizationConfig(
            org_id=org_id,
            config={
                "config_version": "2.0",
                "admin_toggles": {"members": {"signup_mode": signup_mode}, "security": security},
            },
            creation_date=str(datetime.now()),
            update_date=str(datetime.now()),
        )
    )
    await db.commit()


async def _user(db, email, user_id=500, **kw):
    u = User(
        id=user_id,
        username=f"user{user_id}",
        first_name="Existing",
        last_name="User",
        email=email,
        password="argon2-hash",
        user_uuid=f"user_{user_id}",
        signup_method="invite",
        creation_date=str(datetime.now()),
        update_date=str(datetime.now()),
        **kw,
    )
    db.add(u)
    await db.commit()
    await db.refresh(u)
    return u


async def _link(db, user_id, oid=OID):
    db.add(
        UserExternalIdentity(
            user_id=user_id, provider="microsoft", issuer=TENANT_ID, subject=oid,
            email_at_link="old@example.com",
        )
    )
    await db.commit()


async def _member(db, user_id, org_id):
    db.add(
        UserOrganization(
            user_id=user_id, org_id=org_id, role_id=4,
            creation_date=str(datetime.now()), update_date=str(datetime.now()),
        )
    )
    await db.commit()


def _invite_redis(invited_key=None):
    """The invite store the router reads through redis.Redis.from_url."""
    store = {invited_key: b'{"pending": true}'} if invited_key else {}
    return Mock(
        get=Mock(side_effect=lambda k: store.get(k)),
        ttl=Mock(return_value=3600),
        set=Mock(),
        close=Mock(),
    )


@contextlib.contextmanager
def _env(invite_redis=None):
    """Stub the outbound edges; keep tokens, policy, DB and linking real."""
    config = SimpleNamespace(
        redis_config=SimpleNamespace(redis_connection_string="redis://localhost:6379")
    )
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch("src.routers.auth.set_auth_cookies"))
        stack.enter_context(patch("src.routers.auth.get_learnhouse_config", return_value=config))
        stack.enter_context(
            patch("redis.Redis.from_url", return_value=invite_redis or _invite_redis())
        )
        stack.enter_context(patch("src.services.auth.microsoft.update_login_info", AsyncMock()))
        stack.enter_context(patch("src.services.auth.microsoft.record_audit_event", AsyncMock()))
        stack.enter_context(
            patch("src.security.features_utils.usage.check_limits_with_usage", AsyncMock())
        )
        stack.enter_context(
            patch("src.security.features_utils.usage.increase_feature_usage", AsyncMock())
        )
        stack.enter_context(patch("src.routers.users._invalidate_session_cache"))
        stack.enter_context(
            patch("src.services.orgs.join_notifications.notify_user_joined_org", AsyncMock())
        )
        yield


def _fake_create_user(db):
    """create_user stand-in: inserts the account and its membership like the
    real one, without analytics, webhooks or the welcome email."""

    async def create_user(request, db_session, current_user, user_object, org_id, **kw):
        u = User(
            username=user_object.username,
            first_name=user_object.first_name,
            last_name=user_object.last_name,
            email=user_object.email,
            password="",
            user_uuid="user_new",
            email_verified=True,
            signup_method=kw.get("signup_provider"),
            creation_date=str(datetime.now()),
            update_date=str(datetime.now()),
        )
        db_session.add(u)
        await db_session.commit()
        await db_session.refresh(u)
        await _member(db_session, u.id, org_id)
        return UserRead.model_validate(u)

    return AsyncMock(side_effect=create_user)


async def _post(client, token, nonce, org_id=1, **params):
    if org_id is not None:
        params["org_id"] = org_id
    return await client.post(
        "/api/v1/auth/oauth",
        params=params,
        json={"provider": "microsoft", "id_token": token, "nonce": nonce},
    )


async def _links(db):
    return (await db.execute(select(UserExternalIdentity))).scalars().all()


def _session_issued_ago(email, seconds):
    """An access token as create_access_token mints it, but back-dated
    (create_access_token always stamps iat with the current time)."""
    claims = decode_jwt(create_access_token({"sub": email}))
    claims["iat"] = int(time.time()) - seconds
    return jwt.encode(claims, JWT_SECRET_KEY, algorithm=ALGORITHM)


async def _session_accepted(user, access_token):
    """Run a session cookie through the real get_current_user checks."""
    request = Mock()
    request.headers = Mock(get=Mock(return_value=""))
    request.cookies = {JWT_COOKIE_NAME: access_token}
    request.state = Mock()
    with patch("src.security.auth.security_get_user", AsyncMock(return_value=user)), patch(
        "src.security.auth._is_token_revoked_for_user", return_value=False
    ), patch("src.security.auth._record_activity_from_request"):
        try:
            await get_current_user(request=request, db_session=Mock())
        except HTTPException:
            return False
    return True


class TestPolicy:
    async def test_org_that_disallows_microsoft_refuses_before_checking_the_token(
        self, client, db, org, entra
    ):
        await _org_config(db, org.id, methods=["google"])
        nonce = new_raw_nonce()
        with _env():
            resp = await _post(client, entra.token(nonce), nonce)

        assert resp.status_code == 403
        detail = resp.json()["detail"]
        assert detail["code"] == "AUTH_METHOD_NOT_ALLOWED"
        assert detail["allowed_methods"] == ["google"]
        entra.fetch.assert_not_awaited()
        assert entra.redis.store == {}  # nonce not consumed

    async def test_org_that_allows_microsoft_proceeds(self, client, db, org, entra):
        await _org_config(db, org.id, signup_mode="open", methods=["microsoft"])
        nonce = new_raw_nonce()
        with _env(), patch("src.services.users.users.create_user", _fake_create_user(db)):
            resp = await _post(client, entra.token(nonce), nonce)
        assert resp.status_code == 200

    async def test_body_requires_id_token_and_nonce(self, client, org):
        resp = await client.post(
            "/api/v1/auth/oauth", json={"provider": "microsoft", "id_token": "x"}
        )
        assert resp.status_code == 422

    async def test_invalid_token_is_401(self, client, db, org, entra):
        await _org_config(db, org.id)
        nonce = new_raw_nonce()
        with _env():
            resp = await _post(client, entra.token(nonce, aud="another-app"), nonce)
        assert resp.status_code == 401
        assert await _links(db) == []


class TestInvitedUsers:
    async def test_invited_new_user_signs_in(self, client, db, org, entra):
        await _org_config(db, org.id)
        invite_key = f"invited_user:{STAFF_EMAIL}:org:{org.org_uuid}"
        invite_redis = _invite_redis(invite_key)
        create_user = _fake_create_user(db)
        nonce = new_raw_nonce()

        with _env(invite_redis), patch("src.services.users.users.create_user", create_user):
            resp = await _post(client, entra.token(nonce), nonce)

        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["user"]["email"] == STAFF_EMAIL

        # Session provenance: method and org recorded like Google's.
        claims = decode_jwt(body["tokens"]["access_token"])
        assert claims[AMR_CLAIM] == "microsoft"
        assert claims[SORG_CLAIM] == org.id

        # Account created in the org, with the stable identity linked.
        assert create_user.await_args.args[4] == org.id
        assert create_user.await_args.kwargs["signup_provider"] == "microsoft"
        [link] = await _links(db)
        assert (link.issuer, link.subject, link.email_at_link) == (TENANT_ID, OID, STAFF_EMAIL)

        # The pending invite is marked accepted.
        invite_redis.set.assert_called_once()
        assert invite_key == invite_redis.set.call_args.args[0]

    async def test_invited_existing_account_is_linked_and_joined(self, client, db, org, entra):
        await _org_config(db, org.id)
        user = await _user(db, "Staff.Member@Example.com", email_verified=False)
        nonce = new_raw_nonce()

        with _env(_invite_redis(f"invited_user:{STAFF_EMAIL}:org:{org.org_uuid}")):
            resp = await _post(client, entra.token(nonce), nonce)

        assert resp.status_code == 200, resp.text
        assert resp.json()["user"]["id"] == user.id
        [link] = await _links(db)
        assert link.user_id == user.id
        membership = (await db.execute(
            select(UserOrganization).where(UserOrganization.user_id == user.id)
        )).scalars().first()
        assert membership is not None and membership.org_id == org.id
        await db.refresh(user)
        assert user.email_verified is True  # proven by the Microsoft-verified email

    async def test_invite_only_without_invite_is_refused(self, client, db, org, entra):
        await _org_config(db, org.id)
        nonce = new_raw_nonce()
        with _env():
            resp = await _post(client, entra.token(nonce), nonce)
        assert resp.status_code == 403
        assert await _links(db) == []

    async def test_unverified_email_cannot_claim_an_invite(self, client, db, org, entra):
        """xms_edov=false: the token's email is not proof, so an invite sent to
        that address does not admit it."""
        await _org_config(db, org.id)
        nonce = new_raw_nonce()
        with _env(_invite_redis(f"invited_user:{STAFF_EMAIL}:org:{org.org_uuid}")):
            resp = await _post(client, entra.token(nonce, xms_edov=False), nonce)
        assert resp.status_code == 401
        assert resp.json()["detail"]["code"] == "MICROSOFT_EMAIL_UNVERIFIED"

    async def test_missing_email_without_link_is_refused(self, client, db, org, entra):
        await _org_config(db, org.id, signup_mode="open")
        nonce = new_raw_nonce()
        with _env():
            resp = await _post(client, entra.token(nonce, email=ms_omit, xms_edov=ms_omit), nonce)
        assert resp.status_code == 401
        assert resp.json()["detail"]["code"] == "MICROSOFT_EMAIL_UNVERIFIED"


class TestAutoJoin:
    async def test_auto_join_domain_applies_to_microsoft(self, client, db, org, entra, monkeypatch):
        await _org_config(db, org.id)
        monkeypatch.setenv("LEARNHOUSE_OAUTH_AUTO_JOIN_DOMAINS", "Example.com")
        nonce = new_raw_nonce()
        with _env(), patch(
            "redis.Redis.from_url", side_effect=AssertionError("auto-join must not consult Redis")
        ), patch("src.services.users.users.create_user", _fake_create_user(db)):
            resp = await _post(client, entra.token(nonce), nonce)
        assert resp.status_code == 200, resp.text

    async def test_auto_join_ignores_an_editable_account_email(self, client, db, org, entra, monkeypatch):
        """A linked identity whose token proves no email must not auto-join by
        the account's own email, which its owner can change in their profile."""
        await _org_config(db, org.id)
        monkeypatch.setenv("LEARNHOUSE_OAUTH_AUTO_JOIN_DOMAINS", "example.com")
        user = await _user(db, "self-edited@example.com")
        await _link(db, user.id)
        nonce = new_raw_nonce()
        with _env():
            resp = await _post(client, entra.token(nonce, xms_edov=False), nonce)
        assert resp.status_code == 403


class TestLinking:
    async def test_linked_identity_signs_in_regardless_of_email(self, client, db, org, entra):
        """(tid, oid) is the key: a renamed mailbox, or no email claim at all,
        still reaches the linked account."""
        await _org_config(db, org.id)
        user = await _user(db, "before-rename@example.com")
        await _link(db, user.id)
        await _member(db, user.id, org.id)
        nonce = new_raw_nonce()
        with _env():
            resp = await _post(
                client, entra.token(nonce, email="after-rename@example.com"), nonce
            )
        assert resp.status_code == 200, resp.text
        assert resp.json()["user"]["id"] == user.id
        assert resp.json()["user"]["email"] == "before-rename@example.com"

    async def test_account_linked_to_another_identity_is_refused(self, client, db, org, entra):
        """A recycled address: the new holder's identity must not take over the
        previous holder's account (or training records)."""
        await _org_config(db, org.id, signup_mode="open")
        user = await _user(db, STAFF_EMAIL)
        await _link(db, user.id, oid="dddddddd-dddd-dddd-dddd-dddddddddddd")
        nonce = new_raw_nonce()
        with _env():
            resp = await _post(client, entra.token(nonce), nonce)
        assert resp.status_code == 409
        assert resp.json()["detail"]["code"] == "MICROSOFT_IDENTITY_CONFLICT"
        assert len(await _links(db)) == 1

    async def test_apex_sign_in_without_org(self, client, db, entra):
        user = await _user(db, STAFF_EMAIL)
        nonce = new_raw_nonce()
        with _env():
            resp = await _post(client, entra.token(nonce), nonce, org_id=None)
        assert resp.status_code == 200, resp.text
        claims = decode_jwt(resp.json()["tokens"]["access_token"])
        assert claims[AMR_CLAIM] == "microsoft"
        assert SORG_CLAIM not in claims
        [link] = await _links(db)
        assert link.user_id == user.id

    async def test_replayed_token_is_refused(self, client, db, entra):
        await _user(db, STAFF_EMAIL)
        nonce = new_raw_nonce()
        token = entra.token(nonce)
        with _env():
            first = await _post(client, token, nonce, org_id=None)
            second = await _post(client, token, nonce, org_id=None)
        assert first.status_code == 200
        assert second.status_code == 401
        assert second.json()["detail"]["code"] == "MICROSOFT_TOKEN_REPLAYED"

    async def test_first_link_to_an_existing_account_clears_its_password(self, client, db, entra):
        """Pre-account hijack: whoever registered (or re-addressed) an account
        to this email before its owner first signed in keeps neither the
        password nor any session they already hold."""
        user = await _user(db, STAFF_EMAIL)
        assert user.password
        stale = _session_issued_ago(STAFF_EMAIL, 120)
        assert await _session_accepted(user, stale)
        nonce = new_raw_nonce()

        with _env(), patch("src.security.auth.revoke_user_sessions_before") as revoke:
            resp = await _post(client, entra.token(nonce), nonce, org_id=None)

        assert resp.status_code == 200, resp.text
        await db.refresh(user)
        assert user.password == ""
        assert user.password_changed_at is not None
        assert revoke.call_args.args[0] == user.id
        # The session minted for this sign-in survives the cutoff; the old one does not.
        assert await _session_accepted(user, resp.json()["tokens"]["access_token"])
        assert not await _session_accepted(user, stale)

    async def test_returning_linked_user_keeps_their_password(self, client, db, entra):
        user = await _user(db, STAFF_EMAIL)
        await _link(db, user.id)
        nonce = new_raw_nonce()
        with _env(), patch("src.security.auth.revoke_user_sessions_before") as revoke:
            resp = await _post(client, entra.token(nonce), nonce, org_id=None)
        assert resp.status_code == 200, resp.text
        await db.refresh(user)
        assert user.password == "argon2-hash"
        assert user.password_changed_at is None
        revoke.assert_not_called()
