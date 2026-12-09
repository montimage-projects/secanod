"""API-key authentication and role authorization for the gateway."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Request
from fastapi.security import APIKeyHeader

from secanod_api_gateway.config import AuthKeyConfig

API_KEY_HEADER = "X-API-Key"
api_key_header = APIKeyHeader(name=API_KEY_HEADER, auto_error=False)

Permission = Literal["read", "feedback", "admin"]
ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    "operator": frozenset({"read", "feedback"}),
    "admin": frozenset({"read", "feedback", "admin"}),
}


@dataclass(frozen=True)
class Principal:
    """The caller identity established for one request."""

    name: str | None
    role: str | None
    authenticated: bool

    def allows(self, permission: Permission) -> bool:
        return self.role is not None and permission in ROLE_PERMISSIONS[self.role]


def anonymous_principal() -> Principal:
    return Principal(name=None, role=None, authenticated=False)


def api_key_digest(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def authenticate_api_key(api_key: str | None, keys: list[AuthKeyConfig]) -> Principal:
    if api_key is None or api_key == "":
        return anonymous_principal()
    digest = api_key_digest(api_key)
    matched = None
    for key in keys:
        if hmac.compare_digest(digest, key.api_key_hash):
            matched = key
    if matched is not None:
        return Principal(name=matched.name, role=matched.role, authenticated=True)
    raise HTTPException(status_code=401, detail="invalid API key")


def _authorize(principal: Principal, permission: Permission) -> Principal:
    if principal.allows(permission):
        return principal
    if principal.authenticated:
        raise HTTPException(status_code=403, detail="insufficient permissions")
    raise HTTPException(status_code=401, detail="authentication required")


async def optional_read_principal(
    request: Request,
    api_key: Annotated[str | None, Depends(api_key_header)],
) -> Principal:
    """Authenticate a read caller when a key is supplied or reads are protected."""

    auth = request.app.state.config.api.auth
    principal = authenticate_api_key(api_key, auth.keys)
    if not principal.authenticated and not auth.read_requires_auth:
        request.state.principal = principal
        return principal
    authorized = _authorize(principal, "read")
    request.state.principal = authorized
    return authorized


def write_permission_for_path(path: str) -> Permission:
    if path == "/v1/feedback" or path.startswith("/v1/feedback/"):
        return "feedback"
    return "admin"


async def require_write_principal(
    request: Request,
    api_key: Annotated[str | None, Depends(api_key_header)],
) -> Principal:
    """Authorize writes by target resource before the read-only POC rejects them."""

    principal = authenticate_api_key(api_key, request.app.state.config.api.auth.keys)
    authorized = _authorize(principal, write_permission_for_path(request.url.path))
    request.state.principal = authorized
    return authorized
