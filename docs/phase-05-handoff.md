# Phase 05 handoff — Digital Twin UI exploration and controlled replay

Phase 05 implements the **GARUD-AI Digital Twin UI exploration and controlled replay engine**, establishing state normalization, model-guided navigation graph generation, sensitive data redaction, security screen guard enforcement, and reproducible interaction trace replay.

## 1. Architecture and Components

- **State Normalization & Redaction (`analysis/digital_twin/state.py`):**
  - Canonical 64-character SHA-256 state hashing over normalized UI component trees.
  - Automatic redaction of sensitive credentials, payment details, passwords, PINs, and card data to `[REDACTED]`.
  - Security screen guard triggers: `FINANCIAL_GUARD`, `ROOT_GUARD`, `ACCESSIBILITY_GUARD`, `DEVICE_ADMIN_GUARD`, `INSTALL_GUARD`, `PERMISSION_GUARD`, `OVERLAY_GUARD`.
  - Semantic activity purpose classification: `main_dashboard`, `splash`, `login`, `registration`, `settings`, `payment_form`, `webview`, `dialog`, `general_activity`.

- **Model-Guided Explorer (`analysis/digital_twin/explorer.py`):**
  - DroidBot-like model-guided state transition graph synthesis (`synthesize_ui_graph_from_manifest`).
  - Finite action budget enforcement: `max_actions=50`, `max_depth=8`, `timeout_seconds=300`.
  - Explicit denylist for high-risk guard actions (`DENIED_GUARD_ACTIONS`).
  - Behavioral event correlation linking network and logcat observations to state transitions (`correlate_events_with_transition`).

- **Controlled Replay Engine (`analysis/digital_twin/replay.py`):**
  - Sequential playback trace validation (`build_replay_sequence`).
  - Path continuity verification and deviation detection.
  - Guard violation tracking with explicit divergence flagging.

- **Database Persistence (`db/migrations/versions/0007_digital_twin.py`):**
  - Schema migration applied to live PostgreSQL: `0007_digital_twin (head)`.
  - Tables: `ui_explorations`, `ui_states`, `ui_transitions`.
  - Encrypted artifact storage in MinIO quarantine bucket (`kind='ui_graph'`, AES-256-GCM).

- **Worker Task (`workers/tasks/explore.py`):**
  - Celery task `garud.explore` registered and running.
  - Automatically triggered upon intake or on-demand via API.

- **API Endpoints (`api/app/digital_twin/routes.py`):**
  - `POST /api/v1/investigations/{id}/explorations` (HTTP 202 queued, rate-limited, idempotent).
  - `GET /api/v1/investigations/{id}/ui-graph` (Strictly validates against `contracts/schemas/UIGraph.json`).
  - `GET /api/v1/investigations/{id}/replay/{run_id}` (Returns reproducible step sequence and deviations).

- **Frontend Digital Twin Panel (`frontend/src/DigitalTwinPanel.tsx` & `core.tsx`):**
  - Interactive State Graph canvas with role badges, control metrics, and transition connectors.
  - Deep State Inspector drawer showing sanitized control hierarchy and bounding boxes.
  - Step-by-step Interaction Replay player with deviation warnings and active step scrubber.
  - High-contrast Accessible View showing full declared UI states and action transitions.

## 2. Linux/KVM Limitation & Guardrails

- Host environment is Windows 11 with Docker Desktop (no `/dev/kvm`).
- `RUNNER_ENABLED=false` remains strictly enforced.
- No APK was executed directly on Windows or inside unisolated application containers.
- When the external runner is offline, state graphs are synthesized from manifest components and decompiled layouts, explicitly carrying `status="partial"` and documented coverage gaps.
- Live emulator execution and real UIAutomator node tree capture remain unverified until a dedicated Linux/KVM runner is attached.

## 3. OpenAPI Contract

- Updated `contracts/openapi-phase05.json` documenting 34 API endpoints and Draft 2020-12 versioned schemas.

