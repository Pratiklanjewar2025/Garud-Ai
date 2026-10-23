# GARUD-AI — Evaluator & Investigator Demonstration Script

**System Version:** 1.0.0-release  
**Target Environment:** Local Docker Compose Stack (`http://127.0.0.1:4173`)  
**Host Architecture:** Windows 11 / Linux (Docker Engine, PostgreSQL 17 + pgvector, Redis, MinIO, Celery Workers)  
**Host Enclave Safety:** `RUNNER_ENABLED=false` on Windows 11 host (offline runner explicitly disclosed in coverage denominator).

---

## 1. Demonstration Overview

This script guides evaluators, investigators, and officers through a live demonstration of GARUD-AI:

- **Scenario 1:** End-to-end forensic triage of a single suspicious APK (Static analysis, MITRE ATT&CK mapping, Live Threat Feeds matching, Threat Memory Bank continuous learning, 64-D Malware DNA fingerprinting, Explainable Risk Engine, Append-Only Cryptographic Custody Chain, and Verifiable Forensic PDF Dossier generation).
- **Scenario 2:** Comparative multi-APK investigation (Side-by-side specimen comparison, 64-D DNA cosine similarity radar, permissions/components differential, and risk evolution).
- **Scenario 3:** Fast Command Palette navigation and forensic tamper-detection verification.

---

## 2. Prerequisites & Access

1. Open your browser and navigate to:  
   👉 **`http://127.0.0.1:4173`**
2. Sign in with the bootstrapped investigator credentials or register a local testing profile:
   - **Email:** `investigator@garud.local` (or generated investigator account)
   - **Password:** `<investigator_password>`

---

## 3. Scenario 1: Single APK End-to-End Investigation

### Step 1: Upload APK Specimen
1. On the main Dashboard, locate the **"New APK intake"** panel.
2. Enter a case title: `Cerberus Banking Trojan Specimen #101`.
3. Click **Choose File** and select an authorized test APK (e.g. `tests/fixtures/fdroid-1.23.2.apk` or test specimen).
4. Click **Upload APK**.
5. **Observed Output:**
   - Intake is accepted with HTTP `202 Accepted`.
   - Immutable SHA-256 digest is calculated immediately.
   - The analysis progress strip transitions from `queued` $\to$ `static` $\to$ `partial/completed`.

### Step 2: Static Inspection & Security Findings
1. Click the **"Static Analysis"** tab.
2. **Observed Output:**
   - **Package Identity:** Package name, version code, target SDK level, and application label.
   - **Declared Permissions:** Highlighted dangerous permissions (`SEND_SMS`, `SYSTEM_ALERT_WINDOW`, `RECEIVE_BOOT_COMPLETED`).
   - **Component Breakdown:** Filterable inventory of declared Activities, Services, Receivers, and Content Providers.
   - **Certificate & Signing:** Cryptographic certificate thumbprints, algorithm details, and signing integrity.

### Step 3: MITRE ATT&CK® Mobile Matrix Mapping
1. Click the **"ATT&CK Matrix"** tab.
2. **Observed Output:**
   - Visual matrix mapping observed findings to official MITRE Mobile v14.1 tactics and techniques.
   - Specific techniques flagged with confidence ratings and forensic rationales (e.g., *T1437: Application Layer Protocol*, *T1418: Software Discovery*).
   - Coverage gaps clearly disclosed for techniques requiring live runtime telemetry.

### Step 4: Global Threat Feeds & IOC Matching
1. Click the **"Threat Feeds & Memory"** tab.
2. **Observed Output:**
   - Live synchronization status for global threat feeds: **MalwareBazaar**, **URLhaus**, and **AbuseIPDB**.
   - Cross-referenced indicator matches: Any extracted network endpoints, domains, or hashes matched against curated threat intelligence.
   - One-click **"Sync Feeds Now"** trigger for immediate hourly feed synchronization.

### Step 5: Threat Memory Bank & Continuous Self-Learning
1. Scroll down to the **"Threat Memory Bank"** section.
2. Review the Nearest Variants Radar showing proximity to known threat families in the pgvector embedding space.
3. In the **"Commit to Threat Memory"** panel:
   - Select Malware Family: `Cerberus`.
   - Enter Verdict: `Malicious`.
   - Threat Actor: `TA-FINANCIAL-01`.
   - Add Analyst Notes: `Verified banking overlay trojan targeting OTP credentials.`
4. Click **Commit Specimen to Knowledge Bank**.
5. **Observed Output:**
   - Specimen is committed into pgvector.
   - Status badge transitions to `COMMITTED TO MEMORY BANK`.
   - A cryptographic custody event `threat_memory.learned` is automatically appended to the evidence ledger.

### Step 6: Explainable Risk Scoring Engine
1. Click the **"Explainable Risk"** tab.
2. **Observed Output:**
   - Calculated security risk score (0–100) with categorical severity badge (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
   - Complete mathematical breakdown: Base finding weights, dangerous permissions multipliers, threat feed match bonuses, and digital twin factor contributions.
   - 95% Confidence Interval and explicit uncertainty disclosures.

### Step 7: Append-Only Cryptographic Chain of Custody (USP6)
1. Click the **"Forensic Chain & Coverage"** tab.
2. **Observed Output:**
   - Chronological immutable ledger of all evidence handling events (`sample_ingested`, `evidence_created`, `threat_memory.learned`, `report_generated`).
   - Every event cryptographically chained via SHA-256 (`previous_event_digest` $\to$ `current_event_digest`).
   - Integrity status banner shows `CHAIN INTEGRITY: VERIFIED (0 Tamper Violations)`.
   - Click **Verify Export Package** to simulate byte-level verification.

### Step 8: Forensic Coverage Matrix & Blind-Spot Engine (USP8)
1. On the same panel, click the **"Coverage Matrix"** sub-tab.
2. **Observed Output:**
   - Mathematical coverage denominator banner:
     $$\text{Coverage \%} = \frac{\sum \text{Succeeded Checks}}{\sum (\text{Attempted} + \text{Available} + \text{Unsupported Environmental Checks})} \times 100$$
   - Failed or unobserved stages explicitly marked with safety verdict `failed_is_not_clean`.
   - Offline dynamic runner accounted for as transparent blind spots (never falsely claiming clean).
   - Ranked list of recommended next authorized testing checks.

### Step 9: Verifiable Legal-Grade Forensic PDF Export
1. Click the top-bar action button: **"Export Dossier"**.
2. Select **Format: PDF** and **Dossier Type: Executive Dossier**.
3. Click **Generate & Download**.
4. **Observed Output:**
   - A valid `%PDF-1.4` forensic dossier is generated and downloaded to your computer.
   - Open the PDF to view the executive header, risk gauge, MITRE matrix, IOC list, limitations statement, and cryptographic attestation block with immutable SHA-256 payload digest.

---

## 4. Scenario 2: Multi-APK Comparison Workflow

### Step 1: Navigate to Comparison Workspace
1. Click the top-bar button **"Compare APKs"** or switch to the **"Specimen Comparison"** tab.

### Step 2: Select Specimens for Comparative Triage
1. Under **Base Specimen (A)**, select your first uploaded investigation.
2. Under **Target Specimen (B)**, select a second specimen or variant.
3. Click **Compute Specimen Delta**.

### Step 3: Review Comparative Intelligence
1. **Observed Output:**
   - **64-D DNA Cosine Similarity Radar:** Proximity gauge displaying similarity score (e.g. `0.985 — Direct Variant / Re-compiled Build`).
   - **Risk Score Shift:** Visual comparison showing base vs target risk scores and point transitions.
   - **Permissions Delta Table:** Three-way categorized breakdown of `Added` (new dangerous capabilities), `Removed`, and `Common` permissions.
   - **Components Delta:** Differential inventory of newly introduced Activities, Services, and Receivers.
   - **Automated Narrative:** High-level executive synthesis summarizing structural evolution between builds.

---

## 5. Scenario 3: Universal Command Palette Navigation

1. Press `Ctrl + K` (or `Cmd + K` on macOS) anywhere in the application.
2. **Observed Output:**
   - The dark cybersecurity Command Palette overlays smoothly.
   - Type `compare` and press `Enter` to jump immediately to the Comparison workspace.
   - Press `Ctrl + K` again, type `threat`, and jump to Live Threat Feeds.
   - Search across active cases and investigations by case title or SHA-256 hash.

---

## 6. Honest Technical Disclosures & Limitations

1. **Windows 11 Enclave:** Dynamic behavioral execution via Linux/KVM (`RUNNER_ENABLED=false`) is offline on this Windows host. In compliance with core project ethics, GARUD-AI never fabricates dynamic telemetry or claims zero-day execution on an offline runner.
2. **Coverage Integrity:** All offline runner checks are explicitly accounted for in the coverage denominator rather than hidden.
3. **External AI Backends:** AI hypothesis generation uses the deterministic reasoner fallback when local Ollama instances are offline, guaranteeing that no hallucinated or uncited assertions enter the forensic chain.

