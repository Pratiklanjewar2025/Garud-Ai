# USP Implementation Matrix — 8 Approved Innovations

| ID | USP | Phases | Concrete deliverables | Proof of completion |
|---|---|---|---|---|
| USP1 | Malware DNA Fingerprinting + Intelligence Cache | P02,P03,P04,P07,P11 | versioned normalized feature fingerprint; exact analysis cache; nearest variant matches and matched-feature explanation | mutation samples rank related cases; unknown samples not silently labeled same family |
| USP2 | APK Digital Twin Simulation Engine | P04,P05,P11 | UI state graph + timed transitions + runtime evidence + bounded replay | explore provided synthetic UI app; inspect screenshot/action→event evidence |
| USP3 | Cybersecurity RAG + Threat Memory | P06,P07,P08,P11 | approved indexed content, previous cases and analyst verdicts, retrieved citations, updated history | cited answer links existing document/evidence; adversarial APK strings do not override instructions |
| USP4 | Multi-Agent AI Investigation Engine | P08,P09,P11 | typed LangGraph workflow, tool-allowlisted nodes, grounded claim validation, cited report summary | model abstains when evidence missing; agent trace linked to run |
| USP5 | Fraud Campaign Correlation + Exfiltration Intelligence | P04,P06,P09,P11 | APK↔IOC↔signer/behavior graph; multi-evidence clusters and exfiltration evidence chain | two related samples connect via known overlapping evidence; no unsupported attacker identity |
| USP6 | Forensic Evidence Chain + Replay | P00,P04,P05,P10,P11 | immutable artifact hashes, append-only custody, replay manifest, verifier, UI view | manipulated evidence fails hash verification; rerun records deviations |
| USP7 | Evasion-Aware Differential Analysis | P03,P04,P10,P11 | static/runtime or two safe environment run comparison; observed disparities with limitations | controlled trigger app yields comparable before/after observation and unknown case |
| USP8 | Investigation Coverage + Blind-Spot Detector | P04,P05,P08,P10,P11 | matrix of attempted/success/failed/unsupported checks, measured UI coverage and next safe tests | failed dynamic run is visible as blind spot and reduces completeness |

## Do not overclaim
A static scanner finding suspicious code does not mean code executed. A shared IP does not prove common actor. Running a second sandbox does not automatically establish evasion. AI citations and threshold calibration require actual evaluation fixtures. All report claims must cite evidence or clearly say hypothesis.
