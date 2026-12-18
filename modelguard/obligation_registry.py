"""Explicit experimental obligations; not approval records."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Obligation:
    name: str
    route: str
    entry: str
    expected: str
    context: tuple[str, ...]

COMMON = ('runtime_packages', 'model_absence', 'metadata_bytes_or_absence',
          'NETSHIELD_THRESHOLD', 'application_initialization', 'request_environment')
HTTP_OBLIGATIONS = (
    Obligation('health_http_200', 'GET /health', 'app.main:create_app.health', 'HTTP 200', COMMON),
    Obligation('health_reports_degraded', 'GET /health', 'app.main:create_app.health', 'status == degraded', COMMON),
    Obligation('predict_refuses_missing_model_503', 'POST /predict', 'app.main:create_app.predict', 'HTTP 503', COMMON + ('valid_request_payload',)),
    Obligation('predict_error_identifies_missing_model', 'POST /predict', 'app.main:create_app.predict', 'error == model_not_loaded', COMMON + ('valid_request_payload',)),
)
