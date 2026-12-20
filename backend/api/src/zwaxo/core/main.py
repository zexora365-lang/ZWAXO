
import logging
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
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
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
from zwaxo.identity.google_authentication import (
    GoogleAuthenticationError,
    authenticate_google_identity,
)
from zwaxo.identity.google_login_attempt_service import (
    GoogleLoginAttemptError,
    consume_google_login_attempt,
    create_google_login_attempt,
)
from zwaxo.identity.google_native_authentication import (
    GoogleNativeAuthenticationError,
    authenticate_google_native_login,
)
from zwaxo.identity.google_native_login_attempt_service import (
    GoogleNativeLoginAttemptError,
    create_google_native_login_attempt,
)
from zwaxo.identity.google_schemas import (
    GoogleLoginCompleteRequest,
    GoogleLoginStartRequest,
    GoogleLoginStartResponse,
    GoogleNativeLoginCompleteRequest,
    GoogleNativeLoginStartRequest,
    GoogleNativeLoginStartResponse,
)
from zwaxo.identity.google_session import (
    GoogleSessionError,
    create_google_session,
)
from zwaxo.identity.login_rate_limiter import (
    LoginRateLimitExceeded,
    consume_google_login_rate_limit,
)
from zwaxo.identity.password_management import (
    IncorrectCurrentPasswordError,
    PasswordReuseError,
    change_password,
)
from zwaxo.identity.password_reset_email import (
    PasswordResetEmailDeliveryError,
    PasswordResetEmailSender,
    get_password_reset_email_sender,
)
from zwaxo.identity.password_reset_rate_limiter import (
    consume_password_reset_confirmation_attempt,
    consume_password_reset_request_attempt,
)
from zwaxo.identity.password_reset_service import (
    InvalidPasswordResetTokenError,
    PasswordResetReuseError,
    confirm_password_reset,
    request_password_reset,
)
from zwaxo.identity.registration import (
    RegistrationConflictError,
    register_user,
)
from zwaxo.identity.schemas import (
    AuthenticatedUserResponse,
    LoginRequest,
    PasswordChangeRequest,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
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

logger = logging.getLogger(__name__)

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    debug=settings.debug,
)


SAFE_VALIDATION_FIELDS = {
    "username",
    "email",
    "password",
    "display_name",
    "identifier",
    "device_name",
    "current_password",
    "new_password",
    "session_id",
    "limit",
    "offset",
    "token",
    "client_id",
    "redirect_uri",
    "code_challenge",
    "authorization_code",
    "state",
    "code_verifier",
    "id_token",
}

SAFE_VALIDATION_MESSAGES = {
    "missing": "Required field is missing.",
    "string_type": "Value must be a string.",
    "string_too_short": "Value is shorter than allowed.",
    "string_too_long": "Value exceeds the allowed length.",
    "string_pattern_mismatch": "Value has an invalid format.",
    "value_error": "Value is invalid.",
    "email": "Email address is invalid.",
    "json_invalid": "Request body must contain valid JSON.",
    "int_parsing": "Value must be an integer.",
    "int_type": "Value must be an integer.",
    "greater_than": "Value is below the allowed range.",
    "greater_than_equal": "Value is below the allowed range.",
    "less_than": "Value exceeds the allowed range.",
    "less_than_equal": "Value exceeds the allowed range.",
    "uuid_parsing": "Identifier has an invalid format.",
    "uuid_type": "Identifier has an invalid format.",
    "list_type": "Value must be a list.",
    "dict_type": "Value must be an object.",
    "bool_parsing": "Value must be a boolean.",
    "bool_type": "Value must be a boolean.",
}

SAFE_VALIDATION_TYPES = set(SAFE_VALIDATION_MESSAGES)


def sanitize_validation_location(
    location: tuple[object, ...],
) -> list[str | int]:
    """Return only recognized API locations and field names."""

    safe_location: list[str | int] = []

    safe_sections = {
        "body",
        "query",
        "path",
        "header",
        "cookie",
    }

    for part in location:
        if isinstance(part, str):
            if part in safe_sections or part in SAFE_VALIDATION_FIELDS:
                safe_location.append(part)
        elif isinstance(part, int) and not isinstance(part, bool):
            continue

    return safe_location


@app.exception_handler(RequestValidationError)
async def request_validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Return validation errors without exposing submitted values."""

    sanitized_errors = []

    for error in exc.errors():
        error_type = error.get("type", "invalid_value")

        if error_type not in SAFE_VALIDATION_TYPES:
            error_type = "invalid_value"

        location = sanitize_validation_location(error.get("loc", ()))

        sanitized_errors.append(
            {
                "loc": location,
                "msg": SAFE_VALIDATION_MESSAGES.get(
                    error_type,
                    "Value is invalid.",
                ),
                "type": error_type,
            }
        )

    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": sanitized_errors},
    )


@app.exception_handler(Exception)
async def unexpected_exception_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    """Hide unexpected internal errors from API clients."""

    logger.exception("Unhandled API exception during request processing.")

    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An unexpected server error occurred."},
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


def get_client_ip(request: Request) -> str:
    """Use the direct connection address, not untrusted forwarded headers."""

    if request.client is not None and request.client.host:
        return request.client.host

    return "unknown"


def ensure_google_native_login_configured() -> None:
    """Reject native Google login when its OAuth clients are not configured."""

    current_settings = get_settings()

    if (
        not current_settings.google_oauth_server_client_id
        or not current_settings.google_oauth_android_client_ids
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Native Google authentication is not configured.",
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
            ip_address=get_client_ip(request),
        )
    except LoginRateLimitExceeded as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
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


@app.post(
    "/v1/auth/google/start",
    response_model=GoogleLoginStartResponse,
)
def google_login_start(
    login_request: GoogleLoginStartRequest,
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
) -> GoogleLoginStartResponse:
    """Create a rate-limited, short-lived Google login attempt."""

    retry_after = consume_google_login_rate_limit(
        db,
        scope="google_start",
        ip_address=get_client_ip(request),
    )

    if retry_after > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many Google login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        attempt = create_google_login_attempt(
            db,
            client_id=login_request.client_id,
            redirect_uri=login_request.redirect_uri,
            code_challenge=login_request.code_challenge,
        )
    except GoogleLoginAttemptError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Google login request is invalid.",
        ) from exc

    return GoogleLoginStartResponse(
        attempt_id=str(attempt.attempt_id),
        state=attempt.state,
        nonce=attempt.nonce,
        expires_at=attempt.expires_at,
    )


@app.post(
    "/v1/auth/google/complete",
    response_model=TokenResponse,
)
def google_login_complete(
    login_request: GoogleLoginCompleteRequest,
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
) -> TokenResponse:
    """Complete Google authentication and create a ZWAXO session."""

    retry_after = consume_google_login_rate_limit(
        db,
        scope="google_complete",
        ip_address=get_client_ip(request),
    )

    if retry_after > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many Google login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        attempt = consume_google_login_attempt(
            db,
            state=login_request.state,
            client_id=login_request.client_id,
            redirect_uri=login_request.redirect_uri,
            code_verifier=login_request.code_verifier,
        )
    except GoogleLoginAttemptError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Google login attempt is invalid or expired.",
        ) from exc

    try:
        identity = authenticate_google_identity(
            login_request.authorization_code,
            attempt=attempt,
            code_verifier=login_request.code_verifier,
        )
    except GoogleAuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google authentication could not be completed.",
        ) from exc

    try:
        user, access_token, expires_in = create_google_session(
            db,
            identity=identity,
            device_name=login_request.device_name,
            ip_address=get_client_ip(request),
        )
    except GoogleSessionError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google authentication could not be completed.",
        ) from exc

    return TokenResponse(
        access_token=access_token,
        expires_in=expires_in,
        user=build_authenticated_user_response(user),
    )


@app.post(
    "/v1/auth/google/native/start",
    response_model=GoogleNativeLoginStartResponse,
)
def google_native_login_start(
    login_request: GoogleNativeLoginStartRequest,
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
) -> GoogleNativeLoginStartResponse:
    """Create a short-lived, one-time native Google login attempt."""

    ensure_google_native_login_configured()

    retry_after = consume_google_login_rate_limit(
        db,
        scope="google_native_start",
        ip_address=get_client_ip(request),
    )

    if retry_after > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many Google login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        attempt = create_google_native_login_attempt(db)
    except GoogleNativeLoginAttemptError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Native Google login request is invalid.",
        ) from exc

    return GoogleNativeLoginStartResponse(
        attempt_id=attempt.attempt_id,
        state=attempt.state,
        nonce=attempt.nonce,
        expires_at=attempt.expires_at,
    )


@app.post(
    "/v1/auth/google/native/complete",
    response_model=TokenResponse,
)
def google_native_login_complete(
    login_request: GoogleNativeLoginCompleteRequest,
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
) -> TokenResponse:
    """Verify a native Google ID token and create a ZWAXO session."""

    ensure_google_native_login_configured()

    retry_after = consume_google_login_rate_limit(
        db,
        scope="google_native_complete",
        ip_address=get_client_ip(request),
    )

    if retry_after > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many Google login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        user, access_token, expires_in = authenticate_google_native_login(
            db,
            id_token=login_request.id_token,
            state=login_request.state,
            device_name=login_request.device_name,
            ip_address=get_client_ip(request),
        )
    except GoogleNativeAuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Google authentication could not be completed.",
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
    "/v1/auth/password/reset/request",
    status_code=status.HTTP_202_ACCEPTED,
)
def request_password_reset_endpoint(
    reset_request: PasswordResetRequest,
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
    email_sender: PasswordResetEmailSender = Depends(  # noqa: B008
        get_password_reset_email_sender
    ),
) -> dict[str, str]:
    ip_address = get_client_ip(request)

    try:
        retry_after = consume_password_reset_request_attempt(
            db,
            email=reset_request.email,
            ip_address=ip_address,
        )

        db.commit()

    except Exception:
        db.rollback()
        raise

    if retry_after > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password-reset requests. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        request_password_reset(
            db,
            email=reset_request.email,
            email_sender=email_sender,
        )
    except PasswordResetEmailDeliveryError:
        pass

    return {
        "detail": (
            "If an eligible account exists, password-reset instructions will be sent."
        )
    }


@app.post(
    "/v1/auth/password/reset/confirm",
    status_code=status.HTTP_204_NO_CONTENT,
)
def confirm_password_reset_endpoint(
    reset_request: PasswordResetConfirmRequest,
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
) -> Response:
    ip_address = get_client_ip(request)

    try:
        retry_after = consume_password_reset_confirmation_attempt(
            db,
            ip_address=ip_address,
        )

        db.commit()

    except Exception:
        db.rollback()
        raise

    if retry_after > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password-reset attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        confirm_password_reset(
            db,
            token=reset_request.token,
            new_password=reset_request.new_password,
            ip_address=ip_address,
            device_name=request.headers.get("user-agent"),
        )
    except InvalidPasswordResetTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The password-reset token is invalid or expired.",
        ) from exc
    except PasswordResetReuseError as exc:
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
            build_session_response(session, current_session.id) for session in sessions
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
