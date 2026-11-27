# Dependency granularity diagnostic

**No new reusable evidence is certified in this diagnostic.**

Original 24 claims: 8 reused, 9 independently passing but withheld, 7 failing and withheld.

The 9 withheld passing claims are an oracle-based *upper bound* on extra reuse opportunities, not an achieved improvement.

Source reconstruction verified for every case: **True**.
Any mismatched cases have their AST-difference fields withheld, not inferred.

| Scenario | Changed Python functions | Withheld passing claims |
|---|---|---:|
| real_hardening_from_old | app/inference.py::ModelService.__init__, app/inference.py::ModelService._load_metadata, app/inference.py::ModelService._load_threshold, app/inference.py::ModelService.health, app/inference.py::ModelService.load, app/inference.py::ModelService.metadata_summary, app/inference.py::ModelService.predict, app/inference.py::ModelServiceError.__init__, app/main.py::create_app, app/main.py::error_response, app/main.py::health, app/main.py::lifespan, app/main.py::metrics, app/main.py::monitoring, app/main.py::monitoring_snapshot_json, app/main.py::predict, app/monitoring.py::monitoring_dashboard_response | 0 |
| real_packaging_successor | none | 0 |
| controlled_dashboard_change | app/monitoring.py::monitoring_dashboard_response | 0 |
| controlled_http_status_bug | app/main.py::error_response | 3 |
| controlled_health_state_bug | app/inference.py::ModelService.health | 3 |
| controlled_error_code_bug | none | 3 |

## Next scientific step
Validate obligation-to-function dependencies with a conservative closure analysis,
an explicit runtime/side-effect trust model, and independently executed HTTP oracles.
Do not use observed pass labels to authorize reuse.
