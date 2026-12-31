# Auth0 FastAPI learning example

Python 3.12; local-only resource-server scaffold. Install with
`python -m pip install -r requirements.txt`. Copy `.env.example` to `.env`
and set your approved tenant DNS hostname (no scheme/path) and exact API
audience. Never commit credentials or real tokens. Start via
`python -m uvicorn app:app --host 127.0.0.1`.

Startup rejects missing/invalid settings. Protected routes accept only
RS256 access tokens from the configured issuer and audience, with expiration
and nonempty subject required; the scoped route requires `read:messages`.
The trusted issuer's JWKS endpoint is used with a bounded timeout and cached
keys. Routes preserve previous response shapes; only access-token claims are
returned by profile, not a userinfo request.

Offline verification: install `requirements-dev.txt`, then
`python -m pytest -q`. Generated test keys and injected resolver avoid all
actual Auth0 accounts or API calls. Production rollout is not part of this
example; requires TLS, ingress resource limits, operational key-rotation and
tenant configuration review, and approved integration validation.

Dependency inputs are `requirements.in` and `requirements-dev.in`; regenerate
both Python 3.12 pin sets with `uv pip compile` when upgrading dependencies.
