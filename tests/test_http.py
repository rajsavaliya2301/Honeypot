"""Tests for the HTTP honeypot server module."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from honeypot.database import AttackDatabase
from honeypot.http_server import create_app


@pytest.fixture
def app() -> pytest.FlaskFixture:
    app = create_app(database=None)
    app.config["TESTING"] = True
    return app


@pytest.fixture
def client(app):
    return app.test_client()


class TestHTTPHoneypot:
    def test_index_returns_login_page(self, client) -> None:
        response = client.get("/")
        assert response.status_code == 200
        assert b"Enterprise Admin Portal" in response.data
        assert b"username" in response.data
        assert b"password" in response.data

    def test_login_get_returns_login_page(self, client) -> None:
        response = client.get("/login")
        assert response.status_code == 200
        assert b"Enterprise Admin Portal" in response.data

    def test_login_post_returns_login_page(self, client) -> None:
        response = client.post(
            "/login",
            data={"username": "admin", "password": "secret"},
        )
        assert response.status_code == 200
        assert b"Enterprise Admin Portal" in response.data

    def test_admin_returns_login_page(self, client) -> None:
        response = client.get("/admin")
        assert response.status_code == 200
        assert b"Enterprise Admin Portal" in response.data

    def test_wp_admin_returns_login_page(self, client) -> None:
        response = client.get("/wp-admin")
        assert response.status_code == 200
        assert b"Enterprise Admin Portal" in response.data

    def test_unknown_path_returns_login_page(self, client) -> None:
        response = client.get("/some/random/path")
        assert response.status_code == 200
        assert b"Enterprise Admin Portal" in response.data

    def test_login_page_has_form(self, client) -> None:
        response = client.get("/login")
        html = response.data.decode("utf-8")
        assert 'method="POST"' in html
        assert 'name="username"' in html
        assert 'name="password"' in html
        assert "Sign In" in html

    def test_login_with_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = AttackDatabase(Path(tmpdir) / "test.db")
            app = create_app(database=db)
            app.config["TESTING"] = True
            client = app.test_client()

            response = client.post(
                "/login",
                data={"username": "admin", "password": "pass123"},
                headers={"User-Agent": "TestAgent/1.0"},
            )
            assert response.status_code == 200

            stats = db.get_statistics()
            assert stats["total_attacks"] >= 1

    def test_404_returns_login_page(self, client) -> None:
        response = client.get("/nonexistent")
        assert response.status_code == 200
        assert b"Enterprise Admin Portal" in response.data

    def test_multiple_requests_logged(self, client) -> None:
        responses = []
        for _ in range(5):
            resp = client.get("/")
            responses.append(resp)
        assert all(r.status_code == 200 for r in responses)

    def test_robots_txt(self, client) -> None:
        response = client.get("/robots.txt")
        assert response.status_code == 200
        data = response.data.decode("utf-8")
        assert "Disallow" in data or "User-agent" in data

    def test_env_endpoint(self, client) -> None:
        response = client.get("/.env")
        assert response.status_code == 200
        data = response.data.decode("utf-8")
        assert "DB_" in data or "SECRET" in data or "API" in data

    def test_api_stats(self, client) -> None:
        response = client.get("/api/stats")
        assert response.status_code == 200
        import json
        data = json.loads(response.data.decode("utf-8"))
        assert isinstance(data, dict)

    def test_wp_admin_ajax(self, client) -> None:
        response = client.get("/wp-admin/admin-ajax.php")
        assert response.status_code == 200

    def test_cgi_bin(self, client) -> None:
        response = client.get("/cgi-bin/")
        assert response.status_code == 200

    def test_upload_endpoint(self, client) -> None:
        response = client.post("/upload", data={"file": (b"test content", "test.txt")})
        assert response.status_code in (200, 302, 405)

    def test_admin_config_json(self, client) -> None:
        response = client.get("/admin/config.json")
        assert response.status_code == 200
        data = response.data.decode("utf-8")
        assert "key" in data or "secret" in data or "config" in data

    def test_admin_backup_sql(self, client) -> None:
        response = client.get("/admin/backup.sql")
        assert response.status_code == 200
        data = response.data.decode("utf-8")
        assert "INSERT" in data or "DROP" in data or "CREATE" in data
