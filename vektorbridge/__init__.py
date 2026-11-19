"""VektorBridge — turn any website into a typed API client.

Capture a site's traffic to a HAR file, analyze it into an ApiSpec, and
generate a typed, stdlib-only Python client. Secrets are read from
environment variables at call time; nothing secret is ever written into
generated code.
"""

from .capture import CaptureError, build_capture_command, capture
from .codegen import (generate_all, generate_client_code, generate_example,
                      generate_readme)
from .har import analyze, dedupe_endpoints, detect_auth, extract_requests, load_har
from .models import ApiSpec, AuthInfo, Endpoint

__version__ = "0.1.0"

__all__ = ["__version__", "ApiSpec", "AuthInfo", "Endpoint", "CaptureError",
           "analyze", "build_capture_command", "capture", "dedupe_endpoints",
           "detect_auth", "extract_requests", "generate_all",
           "generate_client_code", "generate_example", "generate_readme",
           "load_har"]
