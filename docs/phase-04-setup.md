# Phase 04 isolated runner setup (operator action required)

The core Compose stack works on this Windows host with `RUNNER_ENABLED=false`. The Ubuntu WSL instance checked on 2026-10-21 has no `/dev/kvm`; **do not run the Android agent in Docker Desktop, WSL, the API container, or the Celery worker**. A real runtime acceptance test requires a separate Linux/KVM machine with a network boundary reviewed by its operator. Google documents [Linux KVM acceleration](https://developer.android.com/studio/run/emulator-acceleration) and [emulator command line checks](https://developer.android.com/studio/run/emulator-commandline).

## 1. Prepare the separate machine

1. Provision a dedicated Linux x86-64 host with firmware virtualization enabled, sufficient CPU/RAM/disk for one API 35 AVD, and an unprivileged runner account. The account must have read/write access to `/dev/kvm`. Verify `test -c /dev/kvm` and `emulator -accel-check`; the latter must report KVM usable. Install Android SDK command line tools, emulator, platform tools, and an API 35 x86-64 system image. Follow Google's [AVD manager](https://developer.android.com/tools/avdmanager) instructions to create a named AVD.
2. Set `GARUD_BASE_AVD_HOME` to the **base `.avd` directory containing `config.ini`**, not its parent. `config.ini` must identify `abi.type=x86_64` and Android API 35. The agent copies this directory into a fresh temporary AVD for every lease and writes a descriptor pointing only to that copy. The base image is never run directly.
3. Install Python 3.13 or a compatible supported release, `adb`, `emulator`, and optional `tcpdump`. The runner agent itself uses the Python standard library. Run it from a checkout with the same `sandbox/profiles/default.json` bytes as the core stack.

## 2. Establish the network boundary before execution

The infrastructure operator must create a named Linux network namespace dedicated to this runner, a separate emulator interface for capture, sinkhole DNS and mock services, and a default-deny firewall. Allow the runner only to the mTLS gateway on TCP 8443. Deny direct routes to the core API, PostgreSQL, Redis, MinIO, host/LAN and cloud metadata addresses; the Android guest must have no way to reach those services. Do not place Docker socket, production credentials, host shares or real customer data inside the namespace/AVD. Test the deny rules **from inside the namespace**, including representative private subnets, metadata and public destinations, before enabling a job. The agent checks a small deny probe set, but that check alone is not proof of full egress isolation.

After the operator verifies the namespace, firewall and a fresh emulator reset, create a root-owned JSON attestation file with mode `0644` or stricter, outside the repository, containing the exact core profile hash, namespace name, `firewall_test_passed: true`, and the current Unix epoch in `verified_at_epoch`. Example shape:

```json
{"profile_sha256":"<sha256 of sandbox/profiles/default.json>","network_namespace":"garud-runner","firewall_test_passed":true,"verified_at_epoch":0}
```

Replace `0` with the verified current epoch. The agent refuses an attestation older than one hour, a different namespace/profile, missing `/dev/kvm`, failed `emulator -accel-check`, or a reachable deny probe. An operator must refresh the attestation only after rechecking isolation. The attestation is a record of an actual test, never a substitute for one.

## 3. Configure the gateway and credentials

1. Issue a private CA, a gateway server certificate with a SAN matching its DNS name, and a runner client certificate for mutual TLS. Keep private keys outside Git. Put `ca.crt`, `server.crt`, `server.key` in a private directory referenced by `RUNNER_TLS_DIR` on the core host. The runner needs the CA certificate, its client certificate and private key. Restrict TCP 8443 to the approved runner host. The gateway serves only `/api/v1/internal/runner/`; the ordinary web proxy returns 404 for this path.
2. Generate **two independent 32-byte or longer random values** for `RUNNER_SHARED_KEY` and `RUNNER_LEASE_KEY`. Put them only in the private core `.env`; give the runner only `RUNNER_SHARED_KEY`. Set `RUNNER_ENABLED=true` and `RUNNER_GATEWAY_BIND` to the dedicated core host interface reachable from the runner. The lease signing key stays in core. Do not copy `.env`, DB, Redis or object-store credentials to the runner.
3. Check the overlay, then start the separate gateway after certs, firewall and runner host checks pass:

```powershell
docker compose --env-file .env -f infra/compose.yaml -f infra/compose.sandbox.yaml --profile core --profile runner-gateway config --quiet
docker compose --env-file .env -f infra/compose.yaml -f infra/compose.sandbox.yaml --profile core --profile runner-gateway up -d --build
```

Set these on the Linux runner account (using a private service environment, not shell history): `GARUD_RUNNER_GATEWAY=https://<gateway-dns>:8443`, `GARUD_RUNNER_ID`, `RUNNER_SHARED_KEY`, `GARUD_RUNNER_CA`, `GARUD_RUNNER_CERT`, `GARUD_RUNNER_CERT_KEY`, `GARUD_RUNNER_NETNS`, `GARUD_ISOLATION_ATTESTATION`, `GARUD_BASE_AVD_HOME`, `GARUD_AVD_NAME`, and `GARUD_CAPTURE_INTERFACE`. Set `GARUD_CAPTURE_INTERFACE` to the dedicated emulator Ethernet interface; `any` is refused. No privileged network or KVM setup is performed by this repository.

## 4. Acceptance test and limits

Use only an authorized benign APK. Queue the dynamic stage in the investigation UI after code inspection, then invoke `python -m sandbox.runner.agent` from the **verified namespace** as the runner account. Check a real launch screenshot, timestamped trace, artifact hashes, timeline and network metadata; compare PCAP times to the run and verify no guest connection reached forbidden destinations. Confirm the copied AVD directory is deleted and the base image has no installed sample. Exercise a timeout/kill to verify partial coverage. Record the firewall, reset and credential isolation results in the verification report before calling Phase 04 complete.

The implementation records install, launch, process, scoped logcat, screenshot and bounded PCAP metadata when available. File changes and sensitive API instrumentation remain unavailable until a trusted, tested capture adapter exists; the profile reports these as coverage gaps. HTTP plaintext is recorded only when directly observed on port 80; TLS payload is never claimed decrypted. Synthetic contact/SMS insertion is attempted, but a synthetic account authenticator is not installed and is always reported as a gap. The current Windows/WSL environment cannot satisfy the real runtime Definition of Done.
