import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from app import create_app
from app.config import TestingConfig
from app import routes
from phishguard.features.extractor import FEATURE_NAMES, extract_features

output = Path(sys.argv[1])
output.mkdir(parents=True, exist_ok=True)

model_path = output / "qualification_model.joblib"

rng = np.random.default_rng(42)

X = pd.DataFrame(
    rng.random((20, len(FEATURE_NAMES))),
    columns=FEATURE_NAMES
)

y = np.array([0, 1] * 10)

model = RandomForestClassifier(
    n_estimators=5,
    random_state=42,
    n_jobs=1
).fit(X, y)

joblib.dump(model, model_path)

class QualificationConfig(TestingConfig):
    MODEL_PATH = model_path

application = create_app(QualificationConfig)
client = application.test_client()

def capture(response):
    return {
        "status": response.status_code,
        "body": response.get_json()
    }

results = {}

routes._model = None

results["available_health"] = capture(
    client.get("/api/health")
)

url = "https://example.com"

results["prediction"] = capture(
    client.post("/api/predict", json={"url": url})
)

direct_features = pd.DataFrame(
    [extract_features(url)],
    columns=FEATURE_NAMES
)

expected = (
    "PHISHING"
    if int(model.predict(direct_features)[0]) == 1
    else "LEGITIMATE"
)

results["direct_label"] = expected

results["invalid_url"] = capture(
    client.post("/api/predict", json={"url": ""})
)

results["oversized_batch"] = capture(
    client.post(
        "/api/batch",
        json={"urls": [url] * 51}
    )
)

# Test the unavailable-model state separately.
routes._model = None
missing_path = output / "intentionally_missing.joblib"

assert not missing_path.exists()

application.config["MODEL_PATH"] = missing_path

results["missing_health"] = capture(
    client.get("/api/health")
)

results["missing_prediction"] = capture(
    client.post("/api/predict", json={"url": url})
)

checks = {
    "PG-O1":
        results["missing_health"]["status"] == 200,

    "PG-O2":
        results["missing_health"]["body"]["status"] == "degraded"
        and results["missing_health"]["body"]["model_loaded"] is False,

    "PG-O3":
        results["missing_prediction"]["status"] == 503,

    "PG-O4":
        results["invalid_url"]["status"] == 400,

    "PG-O5":
        results["prediction"]["status"] == 200
        and results["prediction"]["body"]["label"] == expected,

    "PG-O6":
        results["oversized_batch"]["status"] == 400
}

results["checks"] = checks
results["qualified"] = all(checks.values())

(output / "observations.json").write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print(json.dumps(results, indent=2))

sys.exit(0 if results["qualified"] else 2)
