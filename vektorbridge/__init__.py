"""VektorBridge — turn any website into a typed API client.

Capture a site's traffic to a HAR file, analyze it into an ApiSpec, and
generate a typed, stdlib-only Python client. Secrets are read from
environment variables at call time; captured HARs are redacted and stored
privately. Generated clients are read-only until an approved activation.
"""

from .artifacts import ArtifactState
from .capture import (CaptureError, CaptureStep, build_capture_command,
                      capture, execute_goal, finalize_capture,
                      make_route_handler, plan_goal)
from .codegen import (CodegenError, GenerationError, function_name,
                      generate_all, generate_client_code, generate_example,
                      generate_readme, static_check_client_code)
from .har import (analyze, dedupe_endpoints, detect_auth,
                  detect_auth_requirements, extract_requests, load_har,
                  template_path)
from .models import (ApiSpec, AuthInfo, Endpoint, FieldProvenance,
                     RISK_DESTRUCTIVE, RISK_READ, RISK_WRITE,
                     risk_for_method)
from .pipeline import (ApprovalError, PipelineError, VerificationError,
                       activate_client, approval_env, approve_client,
                       generate, maintenance, preflight, retention_window,
                       rollback_client, run_capture, verify_live)
from .registry import LeaseError, Registry, RegistryError
from .security import (FORBIDDEN_NETWORKS, ScanResult, SecurityError,
                       TargetPolicy, is_sensitive_key, redact_har, redact_url,
                       scan_file, validate_public_url)

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "ApiSpec", "AuthInfo", "Endpoint", "FieldProvenance",
    "RISK_READ", "RISK_WRITE", "RISK_DESTRUCTIVE", "risk_for_method",
    "ArtifactState",
    "CaptureError", "CaptureStep", "build_capture_command", "capture",
    "execute_goal", "finalize_capture", "make_route_handler", "plan_goal",
    "CodegenError", "GenerationError", "function_name", "generate_all",
    "generate_client_code", "generate_example", "generate_readme",
    "static_check_client_code",
    "analyze", "dedupe_endpoints", "detect_auth",
    "detect_auth_requirements", "extract_requests", "load_har",
    "template_path",
    "PipelineError", "VerificationError", "ApprovalError", "activate_client",
    "approval_env", "approve_client", "generate", "maintenance", "preflight",
    "retention_window", "rollback_client", "run_capture", "verify_live",
    "LeaseError", "Registry", "RegistryError",
    "FORBIDDEN_NETWORKS", "ScanResult", "SecurityError", "TargetPolicy",
    "is_sensitive_key", "redact_url", "validate_public_url", "redact_har",
    "scan_file",
]
