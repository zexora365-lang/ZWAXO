
from fastapi import Depends, FastAPI, HTTPException, Request, status
from sqlalchemy import text
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.database.dependencies import get_db
from zwaxo.identity.authentication import (
    AuthenticationError,
    authenticate_user,
)
from zwaxo.identity.dependencies import get_current_user
from zwaxo.identity.registration import (
    RegistrationConflictError,
    register_user,
)
from zwaxo.identity.schemas import (
    AuthenticatedUserResponse,
    LoginRequest,
    RegistrationRequest,
    RegistrationResponse,
    TokenResponse,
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
