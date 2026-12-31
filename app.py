"""Small Auth0 resource-server example; configuration is checked before serving."""

import os
import re
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Annotated

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

DOMAIN = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?",
    re.IGNORECASE,
)
MAX_TOKEN_CHARS = 8192
bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Settings:
    domain: str
    audience: str

    @classmethod
    def from_env(cls):
        domain = os.environ.get("AUTH0_DOMAIN", "").strip().lower()
        audience = os.environ.get("AUTH0_AUDIENCE", "").strip()
        if not DOMAIN.fullmatch(domain):
            raise ValueError(
                "AUTH0_DOMAIN must be a DNS hostname without scheme, port or path"
            )
        if not audience or len(audience) > 2048 or any(c.isspace() for c in audience):
            raise ValueError("AUTH0_AUDIENCE must be a nonempty audience identifier")
        return cls(domain, audience)

    @property
    def issuer(self):
        return f"https://{self.domain}/"


def create_app(key_resolver: Callable | None = None):
    @asynccontextmanager
    async def lifespan(application):
        load_dotenv()
        settings = Settings.from_env()
        application.state.settings = settings
        application.state.resolve_key = (
            key_resolver
            or jwt.PyJWKClient(
                settings.issuer + ".well-known/jwks.json", timeout=5, lifespan=300
            ).get_signing_key_from_jwt
        )
        yield

    app = FastAPI(lifespan=lifespan)

    def authenticated(
        request: Request,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ):
        unauthorized = HTTPException(
            401,
            "Invalid or missing access token",
            headers={"WWW-Authenticate": "Bearer"},
        )
        if credentials is None or len(credentials.credentials) > MAX_TOKEN_CHARS:
            raise unauthorized
        token = credentials.credentials
        settings = request.app.state.settings
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
                raise unauthorized
            key = request.app.state.resolve_key(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],
                audience=settings.audience,
                issuer=settings.issuer,
                options={"require": ["sub", "exp", "iss", "aud"], "verify_nbf": True},
            )
            if not isinstance(claims["sub"], str) or not claims["sub"].strip():
                raise unauthorized
        except jwt.PyJWTError:
            raise unauthorized from None
        return claims

    def scoped(claims: Annotated[dict, Depends(authenticated)]):
        scope = claims.get("scope", "")
        if not isinstance(scope, str) or "read:messages" not in scope.split():
            raise HTTPException(403, "Insufficient scope")
        return claims

    @app.get("/api/public")
    async def public():
        return {
            "message": "Hello from a public endpoint! You don't need to be authenticated to see this."
        }

    @app.get("/api/private")
    async def private(claims: Annotated[dict, Depends(authenticated)]):
        return {
            "message": "Hello from a private endpoint! You need to be authenticated to see this.",
            "user_id": claims["sub"],
        }

    @app.get("/api/private-scoped")
    async def private_scoped(claims: Annotated[dict, Depends(scoped)]):
        return {
            "message": "Hello from a private endpoint! You need to be authenticated and have a scope of read:messages to see this.",
            "user_id": claims["sub"],
        }

    @app.get("/api/profile")
    async def profile(claims: Annotated[dict, Depends(authenticated)]):
        return {
            "user_id": claims["sub"],
            "email": claims.get("email"),
            "permissions": claims.get("permissions", []),
            "custom_claim": claims.get("https://my-fastapi-api.com/roles"),
        }

    return app


app = create_app()
