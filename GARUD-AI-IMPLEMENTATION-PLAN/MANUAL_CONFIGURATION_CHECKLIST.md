# Manual Configuration — What Cannot Be Automated

| Prerequisite | Class | When | Instructions | Verification | Cost |
|---|---|---|---|---|---|
| Docker Engine + Compose | Mandatory | Before P01 | Install supported stable release; add user to Docker group only if acceptable (root-equivalent privileges) | `docker version`, `docker compose version` | Free |
| Git repository | Mandatory | Before P00 | Create private repo, protect main, no samples/secrets committed, CI access | commit/clone test | Free tier possible |
| Machine storage/RAM | Mandatory | Before P01 | Core roughly ≥16 GB RAM/30 GB disk suggested; ensure disk quotas | `docker system df`, host monitor | Hardware |
| `.env` secrets | Mandatory | Before P01 | Copy example, generate random signing/admin/database secrets; never commit | startup secret scan; no default password | Free |
| Initial investigator | Mandatory | P01 | Explicit secure bootstrap or registration with case ownership; single role allowed | login/revocation smoke test | Free |
| Authorized fixture APKs | Mandatory | P00/P02 | Use own test APK or licensed publicly available sample; document provenance and handling restrictions | sample hash matches manifest | Typically free |
| Android emulator image/SDK/ADB | Conditional mandatory for dynamic | P04 | Download compatible Android system image; configure ADB in runner | boot + install benign demo APK | Free; disk/time |
| Linux/KVM virtualization | Conditional mandatory for dynamic | P04 | Enable CPU VT-x/AMD-V in firmware; use Linux host with `/dev/kvm`, `emulator -accel-check`; isolate host | KVM acceleration probe succeeds | Host/cloud |
| Restricted sandbox networking | Conditional mandatory | P04 | Configure firewall, sinkhole DNS, synthetic endpoints, no routes to LAN/DB/secrets | denylisted network probe blocked | Free infra |
| Local Ollama model | Optional until AI P08, mandatory for AI feature | P08 | Pick tested quantized model fitting RAM; download to persistent model volume, pin model digest | non-hallucination fixture inference | Free model; compute |
| Threat-intel API keys | Optional | P06 | Register only if terms allow; set quota, privacy and secrets | provider test query and rate-limit check | Free/paid varies |
| External vulnerability feed | Recommended | P03 | Cache verified OSV versioned records, terms and rate limits | known dependency fixture has expected advisory | Usually free |
| TLS/domain | Production-only | P12 | Obtain domain/certificate, lock allowed origins, expose only reverse proxy | browser trust + security scanner | Variable |
| GPU | Optional | P08 | Install runtime appropriate to OS and Ollama, test model memory | model cold/warm latency | Variable |
| Backup location/retention | Production-only | P12 | Encrypted DB/object backups + delete policy and restore | restore drill and custody validation | Variable |

## Risk and feasibility limits
- Android emulator containers supplied by Google require Linux/KVM; Windows/macOS Docker Desktop cannot run them as equivalent supported container workload. Use a separate Linux runner or accept static-only mode.
- Some malware detects emulators, delays activation, needs real-world credentials or encrypted traffic; no sandbox can promise full behavioral coverage.
- No sample files should be sent to public malware scanning services by default; API licensing and privacy differ.
- Use synthetic data and mock fraud paths, not real account access, OTP interception from actual customers or unrestricted external endpoints.
