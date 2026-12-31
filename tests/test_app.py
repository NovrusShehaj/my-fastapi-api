from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app import app, create_app


@pytest.fixture
def config(monkeypatch):
    monkeypatch.setenv("AUTH0_DOMAIN", "tenant.example.invalid")
    monkeypatch.setenv("AUTH0_AUDIENCE", "urn:synthetic:api")


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def client(config, key):
    with TestClient(create_app(lambda _: SimpleNamespace(key=key.public_key()))) as c:
        yield c


def token(key, **updates):
    claims = {
        "iss": "https://tenant.example.invalid/",
        "aud": "urn:synthetic:api",
        "sub": "synthetic-user",
        "exp": datetime.now(UTC) + timedelta(minutes=5),
        "scope": "read:messages",
    }
    claims.update(updates)
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "synthetic"})


def auth(t):
    return {"Authorization": f"Bearer {t}"}


@pytest.mark.parametrize(
    "name,value",
    [
        ("AUTH0_DOMAIN", ""),
        ("AUTH0_DOMAIN", "https://bad.invalid"),
        ("AUTH0_DOMAIN", "tenant.invalid/path"),
        ("AUTH0_AUDIENCE", ""),
    ],
)
def test_startup_refuses_bad_configuration(config, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError), TestClient(app):
        pass


def test_public_without_credentials(client):
    assert client.get("/api/public").status_code == 200


@pytest.mark.parametrize(
    "route", ["/api/private", "/api/private-scoped", "/api/profile"]
)
def test_protected_routes(client, route, key):
    assert client.get(route).status_code == 401
    reply = client.get(route, headers=auth(token(key)))
    assert reply.status_code == 200
    assert reply.json()["user_id"] == "synthetic-user"


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://other.example.invalid/"},
        {"aud": "urn:another:api"},
        {"exp": datetime.now(UTC) - timedelta(minutes=1)},
        {"nbf": datetime.now(UTC) + timedelta(minutes=5)},
        {"sub": ""},
    ],
)
def test_claim_validation_fails_closed(client, key, claims):
    assert (
        client.get("/api/private", headers=auth(token(key, **claims))).status_code
        == 401
    )


def test_scope_required(client, key):
    t = token(key, scope="read:profile")
    assert client.get("/api/private", headers=auth(t)).status_code == 200
    assert client.get("/api/private-scoped", headers=auth(t)).status_code == 403


def test_unavailable_keys_fail_closed(config, key):
    def unavailable(_):
        raise jwt.PyJWKClientConnectionError("synthetic unavailable")

    with TestClient(create_app(unavailable)) as c:
        assert c.get("/api/private", headers=auth(token(key))).status_code == 401


def test_oversized_token_refused(client):
    assert client.get("/api/private", headers=auth("x" * 8193)).status_code == 401


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("offline tests must not connect")

    monkeypatch.setattr("socket.socket.connect", blocked)
    monkeypatch.setattr("socket.socket.connect_ex", blocked)
