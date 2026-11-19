"""VektorBridge data models.

Plain dataclasses describing an API that was observed in captured traffic.
No secrets live here: auth is described by kind and by the name of the
environment variable that will hold it, never by a captured value.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class AuthInfo:
    """How one endpoint proves who is calling it.

    kind: one of "bearer", "api_key", "csrf", "cookie", "none".
    detail: what identifies it — header name, query name, or cookie names.
    env_var: the environment variable the generated client reads it from.
    """

    kind: str
    detail: str = ""
    env_var: str = ""


@dataclass
class Endpoint:
    """One observed API endpoint, deduplicated by method + path template."""

    method: str
    path: str  # path template, e.g. "/v1/jobs/{id}"
    query_params: list[str] = field(default_factory=list)
    body_fields: list[str] = field(default_factory=list)
    body_types: dict[str, str] = field(default_factory=dict)
    auth: AuthInfo = field(default_factory=lambda: AuthInfo(kind="none"))
    response_status: int | None = None
    response_content_type: str | None = None
    response_example: dict | list | None = None


@dataclass
class ApiSpec:
    """A whole observed API: its base URL and its deduplicated endpoints."""

    name: str
    base_url: str
    endpoints: list[Endpoint] = field(default_factory=list)
    auth_summary: dict[str, int] = field(default_factory=dict)
