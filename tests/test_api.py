
from fastapi.testclient import TestClient
from zwaxo.core.config import get_settings
from zwaxo.core.main import app
from zwaxo.database.dependencies import get_db

client = TestClient(app)


class FakeDatabaseSession:
    def execute(self, statement):
        assert str(statement) == "SELECT 1"

    def close(self):
        pass


def get_test_db():
    db = FakeDatabaseSession()

    try:
        yield db
    finally:
        db.close()


def test_root_endpoint():
    settings = get_settings()
    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "service": settings.app_name,
        "version": settings.app_version,
        "message": "Welcome to ZWAXO.",
    }


def test_health_endpoint():
    settings = get_settings()
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "service": settings.app_name,
    }


def test_database_health_endpoint():
    app.dependency_overrides[get_db] = get_test_db

    try:
        response = client.get("/health/database")

        assert response.status_code == 200
        assert response.json() == {
            "status": "healthy",
            "database": "connected",
        }
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_api_documentation_is_available():
    response = client.get("/docs")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]


def test_openapi_schema_is_available():
    response = client.get("/openapi.json")

    assert response.status_code == 200
    assert response.json()["info"]["title"] == get_settings().app_name
