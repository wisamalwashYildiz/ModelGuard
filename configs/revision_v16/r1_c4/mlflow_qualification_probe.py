import json
import sys
from pathlib import Path

import mlflow
import mlflow.sklearn
import mlflow.pyfunc

import pandas as pd

from sklearn.linear_model import LogisticRegression
from mlflow.models import infer_signature
from mlflow.pyfunc.scoring_server import init
from fastapi.testclient import TestClient

output = Path(sys.argv[1])

X = pd.DataFrame({
    "feature_a": [0., 0.2, 0.4, 0.6, 0.8, 1.],
    "feature_b": [1., 0.8, 0.6, 0.4, 0.2, 0.]
})

y = [0, 0, 0, 1, 1, 1]

model = LogisticRegression(
    random_state=42
).fit(X, y)

model_path = output / "qualification_model"

signature = infer_signature(
    X,
    model.predict(X)
)

mlflow.sklearn.save_model(
    model,
    str(model_path),
    signature=signature
)

loaded = mlflow.pyfunc.load_model(str(model_path))

client = TestClient(init(loaded))

def capture(response):
    try:
        body = response.json()
    except ValueError:
        body = response.text

    return {
        "status": response.status_code,
        "body": body
    }

results = {
    "mlflow_version": mlflow.__version__,
    "mlflow_source": mlflow.__file__
}

results["ping"] = capture(client.get("/ping"))
results["health"] = capture(client.get("/health"))
results["version"] = capture(client.get("/version"))

payload = {
    "dataframe_split": {
        "columns": list(X.columns),
        "data": X.values.tolist()
    }
}

results["prediction"] = capture(
    client.post("/invocations", json=payload)
)

results["invalid_json"] = capture(
    client.post(
        "/invocations",
        content="{invalid-json",
        headers={"Content-Type": "application/json"}
    )
)

results["invalid_schema"] = capture(
    client.post(
        "/invocations",
        json={
            "dataframe_split": {
                "columns": ["unexpected_feature"],
                "data": [[1.0]]
            }
        }
    )
)

results["unsupported_content_type"] = capture(
    client.post(
        "/invocations",
        content="invalid",
        headers={"Content-Type": "text/plain"}
    )
)

expected = model.predict(X).tolist()

results["direct_predictions"] = expected

body = results["prediction"]["body"]

actual = (
    body.get("predictions")
    if isinstance(body, dict)
    else None
)

checks = {
    "ML-O1":
        results["ping"]["status"] == 200,

    "ML-O2":
        results["health"]["status"] == 200,

    "ML-O3":
        results["prediction"]["status"] == 200
        and actual == expected,

    "ML-O4":
        400 <= results["invalid_json"]["status"] < 500,

    "ML-O5":
        400 <= results["invalid_schema"]["status"] < 500,

    "ML-O6":
        400 <= results["unsupported_content_type"]["status"] < 500
}

results["checks"] = checks
results["qualified"] = all(checks.values())

(output / "observations.json").write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print(json.dumps(results, indent=2))

sys.exit(0 if results["qualified"] else 2)
