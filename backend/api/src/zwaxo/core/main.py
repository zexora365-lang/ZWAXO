
from fastapi import Depends, FastAPI, HTTPException, status
from sqlalchemy import text
from sqlalchemy.orm import Session
from zwaxo.core.config import get_settings
from zwaxo.database.dependencies import get_db
from zwaxo.identity.registration import (
    RegistrationConflictError,
    register_user,
)
from zwaxo.identity.schemas import (
    RegistrationRequest,
    RegistrationResponse,
)

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    debug=settings.debug,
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
