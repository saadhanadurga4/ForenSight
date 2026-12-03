def authenticate_test_client(client, username: str = "examiner1", password: str = "StriveTest!2026"):
    """Registers/logs in a local EXAMINER account on a Flask test client via real /api/auth endpoints."""
    status = client.get("/api/auth/status").get_json()
    if status["setup_required"]:
        resp = client.post(
            "/api/auth/setup",
            json={
                "username": username,
                "display_name": "Test Examiner",
                "password": password,
            },
        )
        assert resp.status_code == 201, resp.get_json()
    elif not status["authenticated"]:
        resp = client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
        )
        assert resp.status_code == 200, resp.get_json()
    return client

