
from fastapi import FastAPI
from fastapi.testclient import TestClient
from zwaxo.core.main import unexpected_exception_handler


def test_unexpected_exception_returns_sanitized_response() -> None:
    test_app = FastAPI()

    test_app.add_exception_handler(
        Exception,
        unexpected_exception_handler,
    )

    @test_app.get("/test-error")
    def trigger_error() -> None:
        raise RuntimeError(
            "Sensitive database connection password: secret-value-123"
        )

    with TestClient(
        test_app,
        raise_server_exceptions=False,
    ) as client:
        response = client.get("/test-error")

    assert response.status_code == 500

    data = response.json()

    assert data == {
        "detail": "An unexpected server error occurred."
    }

    assert "secret-value-123" not in response.text
    assert "database connection" not in response.text.lower()
    assert "runtimeerror" not in response.text.lower()
    assert "traceback" not in response.text.lower()
