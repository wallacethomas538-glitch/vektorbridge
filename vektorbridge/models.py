"""VektorBridge data models.

Plain dataclasses describing an API that was observed in captured traffic.
No secrets live here: auth is described by kind and by the name of the
environment variable that will hold it, never by a captured value.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Side-effect classification for an endpoint. Capture itself is read-only;
# generated clients are read-only until a human approves a mutation.
RISK_READ = "read"
RISK_WRITE = "write"
RISK_DESTRUCTIVE = "destructive"

_METHOD_RISK = {
    "GET": RISK_READ,
    "HEAD": RISK_READ,
    "OPTIONS": RISK_READ,
    "POST": RISK_WRITE,
    "PUT": RISK_WRITE,
    "PATCH": RISK_WRITE,
    "DELETE": RISK_DESTRUCTIVE,
}


def risk_for_method(method):
    """Classify an HTTP method by side-effect risk."""
    return _METHOD_RISK.get(str(method).upper(), RISK_WRITE)


@dataclass
class AuthInfo:
    """One authentication requirement for an endpoint.

    kind: one of "bearer", "api_key", "csrf", "cookie", "basic", "none".
    detail: what identifies it — header name, query name, or cookie names.
    env_var: the environment variable the generated client reads it from.
    location: where the credential belongs — "header", "query", or "cookie".
    secret: whether the value is sensitive and must never be persisted.
    relates_to: for CSRF, the cookie requirement it pairs with.
    """

    kind: str
    detail: str = ""
    env_var: str = ""
    location: str = "header"
    secret: bool = True
    relates_to: str = ""


@dataclass
class Endpoint:
    """One observed API endpoint, deduplicated by origin + method + path."""

    method: str
    path: str  # path template, e.g. "/v1/jobs/{id}"
    origin: str = ""  # scheme://host[:port] this endpoint was observed on
    query_params: list[str] = field(default_factory=list)
    body_fields: list[str] = field(default_factory=list)
    body_types: dict[str, str] = field(default_factory=dict)
    # ``auth`` stays the single highest-priority requirement for backward
    # compatibility; ``auth_requirements`` carries every requirement so that
    # combined schemes (cookie + CSRF, API key in query, ...) survive.
    auth: AuthInfo = field(default_factory=lambda: AuthInfo(kind="none"))
    auth_requirements: list[AuthInfo] = field(default_factory=list)
    risk: str = RISK_READ
    response_status: int | None = None
    response_content_type: str | None = None
    response_example: dict | list | None = None

    def __post_init__(self):
        if not self.risk:
            self.risk = risk_for_method(self.method)
        if not self.auth_requirements and self.auth.kind != "none":
            self.auth_requirements = [self.auth]


@dataclass
class FieldProvenance:
    """Where a scraped field came from and when it was last verified."""

    field: str
    source_url: str
    rule: str
    captured_at: str = ""
    verified_at: str = ""


@dataclass
class ApiSpec:
    """A whole observed API: its origins and its deduplicated endpoints."""

    name: str
    base_url: str
    endpoints: list[Endpoint] = field(default_factory=list)
    auth_summary: dict[str, int] = field(default_factory=dict)
    origins: list[str] = field(default_factory=list)
    provenance: list[FieldProvenance] = field(default_factory=list)

    def __post_init__(self):
        if not self.origins and self.base_url:
            self.origins = [self.base_url]
