from fastapi import FastAPI

app = FastAPI(
    title="ZWAXO API",
    description="The central backend API for the ZWAXO ecosystem.",
    version="0.1.0",
)


@app.get("/")
def root() -> dict[str, str]:
    return {
        "name": "ZWAXO",
        "message": "A World Beyond Social Media.",
        "status": "running",
        "version": "0.1.0",
    }


@app.get("/health")
def health_check() -> dict[str, str]:
    return {
        "status": "healthy",
        "service": "zwaxo-api",
    }
