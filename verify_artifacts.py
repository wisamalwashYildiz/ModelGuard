from pathlib import Path
import hashlib
import sys
root = Path(__file__).resolve().parent
errors = []
seen = set()
for line in (root / "ARTIFACT-SHA256.txt").read_text(encoding="utf-8").splitlines():
    digest, rel = line.split("  ", 1)
    p = root / rel
    if rel in seen or not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != digest:
        errors.append(rel)
    seen.add(rel)
for rel in errors:
    print("FAIL:", rel)
print(f"VERIFIED: {len(seen)-len(errors)} / {len(seen)} listed files")
sys.exit(bool(errors))
