from fastapi import FastAPI
from zwaxo.core.config import get_settings

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    description="The central backend API for the ZWAXO ecosystem.",
    version=settings.app_version,
    debug=settings.debug,
)


@app.get("/")
def root() -> dict[str, str]:
    return {
        "name": "ZWAXO",
        "message": "A World Beyond Social Media.",
        "status": "running",
        "version": settings.app_version,
    }


@app.get("/health")
def health_check() -> dict[str, str]:
    return {
        "status": "healthy",
        "service": "zwaxo-api",
    }
