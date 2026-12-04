from typing import Optional

from sqlalchemy import Column, ForeignKey, Index, Integer
from sqlmodel import Field, SQLModel


class UserExternalIdentity(SQLModel, table=True):
    """A sign-in identity at an external provider, bound to one LearnHouse user.

    The key is the provider's *stable* identifier, never an email address. For
    Microsoft Entra ID that is ``issuer`` = tenant id (``tid``) and ``subject`` =
    object id (``oid``): both are immutable GUIDs, whereas the email and
    ``preferred_username`` claims can be changed by a tenant admin at any time.

    Two unique indexes carry the linking rule (see services/auth/microsoft.py):

    * one row per external identity, so an identity can never sign in to two
      LearnHouse accounts;
    * one row per (user, provider), so an account that is already linked cannot
      silently be re-linked to a *different* identity that happens to present
      the same email (a recycled mailbox address, say).
    """

    __tablename__ = "user_external_identity"
    __table_args__ = (
        Index(
            "ix_user_external_identity_subject",
            "provider",
            "issuer",
            "subject",
            unique=True,
        ),
        Index("ix_user_external_identity_user_provider", "user_id", "provider", unique=True),
        {"extend_existing": True},
    )

    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(
        sa_column=Column(
            Integer,
            ForeignKey("user.id", ondelete="CASCADE"),
            nullable=False,
        )
    )
    provider: str
    issuer: str
    subject: str
    # The verified email the identity presented when it was linked. Audit only;
    # never used to look the identity up again.
    email_at_link: str = ""
    creation_date: str = ""
    last_login_at: Optional[str] = None
