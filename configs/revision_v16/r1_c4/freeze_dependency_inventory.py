import hashlib
import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime, timezone

base = Path(sys.argv[1])
runtime = Path(sys.argv[2])
config = Path(sys.argv[3])

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)
    return h.hexdigest()

def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", str(root), *args]
    ).decode("utf-8").strip()

applications = {
    "PhishGuard": {
        "commit": "6346e3d05410414d953698ed5738c9d6b7ca1c2c",
        "model": "qualification_model.joblib",
        "prefixes": ["app/", "src/phishguard/"],
        "obligations": {
            "PG-O1": ["health", "get_model"],
            "PG-O2": ["health", "get_model"],
            "PG-O3": ["predict", "_validate_url",
                      "_analyse_url", "get_model"],
            "PG-O4": ["predict", "_validate_url"],
            "PG-O5": ["predict", "_validate_url",
                      "_analyse_url", "get_model",
                      "extract_features"],
            "PG-O6": ["batch_predict", "MAX_BATCH_SIZE"]
        }
    },
    "MLflow": {
        "commit": "cfa1baec18f85ca415b6c073e5aa48848ca89f26",
        "model": "qualification_model",
        "prefixes": ["mlflow/"],
        "obligations": {
            "ML-O1": ["init", "ping"],
            "ML-O2": ["init", "ping"],
            "ML-O3": ["init", "transformation",
                      "invocations", "predictions_to_json"],
            "ML-O4": ["invocations", "_decode_json_input"],
            "ML-O5": ["invocations", "_parse_json_data",
                      "PyFuncModel.predict"],
            "ML-O6": ["transformation", "invocations"]
        }
    }
}

manifest = {
    "protocol_id": "MG-V16-R1C4-P01",
    "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
    "applications": {}
}

for name, spec in applications.items():

    root = base / name

    if git(root, "rev-parse", "HEAD") != spec["commit"]:
        raise RuntimeError(f"Unexpected revision: {name}")

    subprocess.run(
        ["git", "-C", str(root), "diff", "--quiet", "HEAD", "--"],
        check=True
    )

    # Read the complete committed Git tree in one operation.
    raw_tree = subprocess.check_output([
        "git", "-C", str(root),
        "ls-tree", "-r", "-z", "HEAD"
    ])

    entries = {}

    for record in raw_tree.split(b"\0"):
        if not record:
            continue

        metadata, relative = record.split(b"\t", 1)
        mode, object_type, object_id = metadata.decode("ascii").split()

        relative = relative.decode("utf-8")

        entries[relative] = {
            "mode": mode,
            "object_type": object_type,
            "object_id": object_id
        }

    source = {}
    repository = {}
    special_entries = {}

    for relative, entry in sorted(entries.items()):

        path = root / relative

        mode = entry["mode"]
        object_id = entry["object_id"]

        in_source = (
            any(relative.startswith(p)
                for p in spec["prefixes"])
            or relative == "pyproject.toml"
            or relative.startswith("requirements")
            or relative in {"setup.py", "setup.cfg", "uv.lock"}
        )

        if mode == "120000":

            link_bytes = subprocess.check_output([
                "git", "-C", str(root),
                "cat-file", "blob", object_id
            ])

            sha = f"git-object:{mode}:{object_id}"

            special_entries[relative] = {
                "mode": mode,
                "object_id": object_id,
                "target": link_bytes.decode(
                    "utf-8", errors="backslashreplace"
                ),
                "inside_source_inventory": in_source,
                "runtime_target_verified": False,
                "coverage_review_required": in_source
            }

            print(
                f"Recorded symlink: {relative}; "
                f"source_boundary={in_source}"
            )

        elif mode == "160000":

            sha = f"git-object:{mode}:{object_id}"

            special_entries[relative] = {
                "mode": mode,
                "object_id": object_id,
                "inside_source_inventory": in_source,
                "runtime_target_verified": False,
                "coverage_review_required": in_source
            }

        elif mode in {"100644", "100755"}:

            if not path.is_file() or path.is_symlink():
                raise RuntimeError(
                    f"Missing or unexpected tracked file: {relative}"
                )

            sha = digest(path)

        else:

            raise RuntimeError(
                f"Unsupported Git entry mode: {relative}: {mode}"
            )

        repository[relative] = sha

        if in_source:
            source[relative] = sha

    model = runtime / name / spec["model"]

    if model.is_file():
        models = {model.name: digest(model)}
    elif model.is_dir():
        models = {
            p.relative_to(model).as_posix(): digest(p)
            for p in sorted(model.rglob("*"))
            if p.is_file()
        }
    else:
        raise FileNotFoundError(model)

    if not models:
        raise RuntimeError(f"No model artifacts: {name}")

    observation = runtime / name / "observations.json"

    baseline = json.loads(
        observation.read_text(encoding="utf-8-sig")
    )

    if set(baseline["checks"]) != set(spec["obligations"]):
        raise RuntimeError(f"Unexpected obligations: {name}")

    if not all(baseline["checks"].values()):
        raise RuntimeError(f"Unqualified baseline: {name}")

    artifacts = {}

    for filename in [
        "observations.json",
        "packages.txt",
        "probe.py"
    ]:
        artifacts[filename] = digest(
            runtime / name / filename
        )

    manifest["applications"][name] = {
        "commit": spec["commit"],
        "tree": git(root, "rev-parse", "HEAD^{tree}"),
        "repository_fingerprints": repository,
        "special_git_entries": special_entries,
        "source_boundary_special_entries": [
            p for p, e in special_entries.items()
            if e["inside_source_inventory"]
        ],
        "shared_source_inventory": source,
        "model_fingerprints": models,
        "qualification_artifact_fingerprints": artifacts,
        "obligations": {
            key: {
                "entry_points": entries,
                "baseline_passed": baseline["checks"][key],
                "source_inventory": "shared_source_inventory",
                "coverage_established": False
            }
            for key, entries in spec["obligations"].items()
        }
    }

    print(json.dumps({
        "application": name,
        "tracked_repository_files": len(repository),
        "inventoried_source_files": len(source),
        "model_files": len(models),
        "special_git_entries": len(special_entries),
        "source_boundary_special_entries": sum(
            e["inside_source_inventory"]
            for e in special_entries.values()
        ),
        "qualified_obligations": len(spec["obligations"])
    }, indent=2))

destination = config / "obligation_inventory.json"

if destination.exists():
    raise FileExistsError(destination)

destination.write_text(
    json.dumps(manifest, indent=2, sort_keys=True),
    encoding="utf-8"
)

print("Dependency inventory recorded.")
