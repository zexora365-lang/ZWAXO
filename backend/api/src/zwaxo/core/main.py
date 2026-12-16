
from uuid import UUID

from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from sqlalchemy import text
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.database.dependencies import get_db
from zwaxo.identity.authentication import (
    AuthenticationError,
    authenticate_user,
)
from zwaxo.identity.dependencies import (
    get_current_session,
    get_current_user,
)
from zwaxo.identity.password_management import (
    IncorrectCurrentPasswordError,
    PasswordReuseError,
    change_password,
)
from zwaxo.identity.registration import (
    RegistrationConflictError,
    register_user,
)
from zwaxo.identity.schemas import (
    AuthenticatedUserResponse,
    LoginRequest,
    PasswordChangeRequest,
    RegistrationRequest,
    RegistrationResponse,
    SecurityActivityListResponse,
    SecurityActivityResponse,
    SessionListResponse,
    SessionResponse,
    TokenResponse,
)
from zwaxo.identity.security_activity import list_security_activity
from zwaxo.identity.session import UserSession
from zwaxo.identity.session_management import (
    SessionNotFoundError,
    list_active_sessions,
    revoke_current_session,
    revoke_session,
)
from zwaxo.identity.user import User

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    debug=settings.debug,
)


def build_authenticated_user_response(
    user: User,
) -> AuthenticatedUserResponse:
    return AuthenticatedUserResponse(
        id=str(user.id),
        username=user.username,
        email=user.email,
        display_name=user.profile.display_name,
        is_active=user.is_active,
    )


def build_session_response(
    user_session: UserSession,
    current_session_id: UUID,
) -> SessionResponse:
    return SessionResponse(
        id=str(user_session.id),
        device_name=user_session.device_name,
        created_at=user_session.created_at,
        expires_at=user_session.expires_at,
        is_current=user_session.id == current_session_id,
    )


@app.get("/")
def root() -> dict[str, str]:
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "message": "Welcome to ZWAXO.",
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {
        "status": "healthy",
        "service": settings.app_name,
    }


@app.get("/health/database")
def database_health(
    db: Session = Depends(get_db),  # noqa: B008
) -> dict[str, str]:
    try:
        db.execute(text("SELECT 1"))
        return {"status": "healthy", "database": "connected"}
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connection unavailable.",
        ) from exc


@app.post(
    "/v1/auth/register",
    response_model=RegistrationResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    registration: RegistrationRequest,
    db: Session = Depends(get_db),  # noqa: B008
) -> RegistrationResponse:
    try:
        user = register_user(db, registration)
    except RegistrationConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    return RegistrationResponse(
        id=str(user.id),
        username=user.username,
        email=user.email,
        display_name=user.profile.display_name,
        is_active=user.is_active,
    )


@app.post(
    "/v1/auth/login",
    response_model=TokenResponse,
)
def login(
    login_request: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
) -> TokenResponse:
    try:
        user, access_token, expires_in = authenticate_user(
            db=db,
            identifier=login_request.identifier,
            password=login_request.password,
            device_name=login_request.device_name,
            ip_address=(
                request.client.host
                if request.client is not None
                else None
            ),
        )
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    return TokenResponse(
        access_token=access_token,
        expires_in=expires_in,
        user=build_authenticated_user_response(user),
    )


@app.get(
    "/v1/auth/me",
    response_model=AuthenticatedUserResponse,
)
def get_authenticated_user(
    current_user: User = Depends(get_current_user),  # noqa: B008
) -> AuthenticatedUserResponse:
    return build_authenticated_user_response(current_user)


@app.post(
    "/v1/auth/password/change",
    status_code=status.HTTP_204_NO_CONTENT,
)
def update_password(
    password_request: PasswordChangeRequest,
    current_session: UserSession = Depends(get_current_session),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> Response:
    try:
        change_password(
            db=db,
            user_id=current_session.user_id,
            current_session=current_session,
            current_password=password_request.current_password,
            new_password=password_request.new_password,
        )
    except IncorrectCurrentPasswordError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        ) from exc
    except PasswordReuseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from the current password.",
        ) from exc

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.post(
    "/v1/auth/logout",
    status_code=status.HTTP_204_NO_CONTENT,
)
def logout(
    current_session: UserSession = Depends(get_current_session),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> Response:
    revoke_current_session(db, current_session)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get(
    "/v1/auth/sessions",
    response_model=SessionListResponse,
)
def get_sessions(
    current_session: UserSession = Depends(get_current_session),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> SessionListResponse:
    sessions = list_active_sessions(
        db=db,
        user_id=current_session.user_id,
    )

    return SessionListResponse(
        sessions=[
            build_session_response(session, current_session.id)
            for session in sessions
        ]
    )


@app.delete(
    "/v1/auth/sessions/{session_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_session(
    session_id: UUID,
    current_session: UserSession = Depends(get_current_session),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> Response:
    try:
        revoke_session(
            db=db,
            user_id=current_session.user_id,
            session_id=session_id,
        )
    except SessionNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active session not found.",
        ) from exc

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get(
    "/v1/auth/security/activity",
    response_model=SecurityActivityListResponse,
)
def get_security_activity(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    current_session: UserSession = Depends(get_current_session),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> SecurityActivityListResponse:
    events, has_more = list_security_activity(
        db=db,
        user_id=current_session.user_id,
        limit=limit,
        offset=offset,
    )

    return SecurityActivityListResponse(
        events=[
            SecurityActivityResponse(
                id=str(event.id),
                event_type=event.event_type,
                device_name=event.device_name,
                created_at=event.created_at,
            )
            for event in events
        ],
        limit=limit,
        offset=offset,
        has_more=has_more,
    )
