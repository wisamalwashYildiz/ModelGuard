# Genuine upstream hardening differential (fixed ModelGuard v1.5 evaluation)

The two pinned commits are authored by the original upstream repository; the code is extracted from Git-blob-verified historical snapshots already downloaded by the independent history audit.

1. `d75e28574f3f3ea9459e9ea5fde8614fae1c7a47` (prior to FastAPI hardening).
2. `847cfc3448e49c9eb9da889cd6b404aeff913329` (FastAPI hardening).

Both applications start in isolated subprocesses without a model binary. The expected before/after behavior is startup failure versus degraded startup with `/health` HTTP 200 and `/predict` HTTP 503. The runner records **observed** statuses; it never assumes expectations are results. The strict audit verdict is success only when both observations match.

This test does **not** prove software equivalence, general IDS accuracy, complete security, or scholarly novelty. It demonstrates one authentic behavioral improvement. The old commit's normal inference path and the new commit's normal inference path are not validated here. Frozen literature and ModelGuard v1.5 remain unchanged.

Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run_ModelGuard_Real_Hardening.ps1` from the project root.
