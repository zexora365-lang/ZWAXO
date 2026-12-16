
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session
from zwaxo.database.dependencies import get_db
from zwaxo.identity.session import UserSession
from zwaxo.identity.tokens import hash_access_token
from zwaxo.identity.user import User

bearer_scheme = HTTPBearer(auto_error=False)


def get_current_session(
    credentials: Annotated[
        HTTPAuthorizationCredentials | None,
        Depends(bearer_scheme),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> UserSession:
    """Return the exact active session associated with a valid access token."""

    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication credentials.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if credentials is None:
        raise unauthorized

    token_hash = hash_access_token(credentials.credentials)
    now = datetime.now(UTC)

    authenticated_session = db.scalar(
        select(UserSession).where(
            UserSession.token_hash == token_hash,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
    )

    if authenticated_session is None:
        raise unauthorized

    if not authenticated_session.user.is_active:
        raise unauthorized

    return authenticated_session


def get_current_user(
    current_session: Annotated[
        UserSession,
        Depends(get_current_session),
    ],
) -> User:
    """Return the user associated with the authenticated session."""

    return current_session.user
