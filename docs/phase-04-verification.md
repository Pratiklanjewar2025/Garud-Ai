# Phase 04 verification — 2026-10-21

## Passed on this Windows/Docker Desktop workspace

- `python -m pytest -q`: **60 passed**, one non-failing local `requests`/`urllib3` dependency warning. Versioned JSON Schemas and the generated `contracts/openapi-phase04.json` validate.
- `npm run build`: TypeScript and Vite production build passed. Browser smoke `python tests/phase04_ui_smoke.py` passed real sign-in, synthetic intake, unsupported runtime state, no fake observations and 390 px mobile layout. Screenshots: [desktop](screenshots/phase04-runtime-unavailable-desktop.png), [mobile](screenshots/phase04-runtime-unavailable-mobile.png).
- Core Compose `config --quiet` and `up -d --build` passed. API, PostgreSQL, Redis and MinIO were healthy; worker, beat, web and proxy ran. The optional gateway overlay passed Compose config validation with both `core` and `runner-gateway` profiles. Gateway service was not started because no operator-issued mTLS certificates or separate runner host exist.
- Alembic live database reported `0006_runtime (head)`. A disposable database passed upgrade to `0005_code_analysis`, upgrade to `0006_runtime`, downgrade to `0005_code_analysis` and upgrade back to `0006_runtime`; the test database was removed.
- Phase 01, 02 and 03 Docker smoke tests passed with the authorized local F-Droid 1.23.2 APK. This APK was parsed only; it was **not executed**. Phase 00 mock/API contract tests are in the Python suite.
- `python tests/phase04_smoke.py` passed owner/anonymous timeline denial, disabled runner status, no runtime records, queue rejection and public-proxy denial of internal RPC.
- `python tests/phase04_rpc_smoke.py` passed HMAC rejection, nonce replay rejection, isolation assertion denial, scoped lease, stored APK hash check, wrong-lease denial, heartbeat rotation, invalid artifact 422, kill switch and post-kill access denial. This used a localhost-only test API with test-only keys and **simulated runner requests**, not an emulator.
- `python tests/phase04_watchdog_smoke.py` passed pending runner timeout and expired heartbeat transitions to explicit `unsupported`/`partial` gaps with no runtime result.
- `python tests/phase04_artifact_smoke.py` passed schema-validated trace upload, encrypted MinIO round trip, owner-scoped evidence download, hash integrity and empty-coverage timeline in a **disposable database**. The trace said explicitly that no APK executed, and had no behavior/network events or findings. The test removed its DB, API container and exact object versions. This verifies persistence mechanics only.
- Recent core logs showed no `Traceback`, `Unhandled` or `ERROR` lines after the corrected tests.

## Not yet verified; Phase 04 Definition of Done remains open

- The Ubuntu WSL instance returned `KVM_DEVICE_ABSENT` for `/dev/kvm`. No separate Linux/KVM runner or restricted network namespace was available. The agent therefore did not run an APK. A real launch screenshot, timestamped execution trace, file/API monitoring and genuine PCAP cannot be claimed.
- Network isolation from private networks and production credentials, mTLS gateway behavior, and clean AVD reset after a real run require an operator-controlled Linux host. The repository only validates configuration and fail-closed host checks here.
- Synthetic contacts/SMS are attempted by the agent, but Android behavior is unverified here. A synthetic account authenticator is not implemented; file and sensitive API traces remain optional `unavailable` sources. The UI and schema carry these gaps. HTTPS plaintext is never inferred from PCAP metadata.

An invalid artifact request initially caused a 500 because the artifact-kind set check used an unsupported Python operator. The validator was moved to a pure bounded module, corrected, unit tested and rerun; it now returns 422. A disposable storage test initially could not delete an object with the app's intentionally write-limited MinIO identity; cleanup now uses the test-only MinIO administrator context for exact object versions. Both final tests passed.

**Status: PARTIALLY COMPLETED.** The implemented core/RPC/storage/UI paths are verified; real isolated execution, egress denial, reset and the end-to-end runtime Definition of Done are blocked by missing Linux/KVM infrastructure. See [operator setup](phase-04-setup.md).
