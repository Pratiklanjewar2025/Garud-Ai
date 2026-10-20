"""Generate the Phase 0 JSON Schema registry and mock OpenAPI document."""

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
SCHEMAS = ROOT / "schemas"
VERSION = "1.0.0"

defs = {
    "uuid": {"type": "string", "format": "uuid"},
    "timestamp": {"type": "string", "format": "date-time"},
    "sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    "observation_kind": {"enum": ["static", "observed", "inferred", "external"]},
    "severity": {"enum": ["info", "low", "medium", "high", "critical"]},
    "stage_result": {"enum": ["pending", "running", "completed", "partial", "failed", "unsupported", "skipped"]},
    "investigation_status": {"enum": ["queued", "intake", "static", "dynamic", "correlation", "scored", "reported", "partial", "failed", "cancelled"]},
    "uuid_list": {"type": "array", "items": {"$ref": "#/$defs/uuid"}, "uniqueItems": True},
    "strings": {"type": "array", "items": {"type": "string"}},
}


def ref(name):
    return {"$ref": f"#/$defs/{name}"}


def string(**kwargs):
    return {"type": "string", **kwargs}


def obj(name, props, required=None, rules=None):
    base = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"https://garud-ai.local/contracts/1.0.0/{name}.json",
        "title": name,
        "type": "object",
        "additionalProperties": False,
        "$defs": defs,
        "properties": {"schema_version": {"const": VERSION}, **props},
        "required": ["schema_version", *(required if required is not None else props.keys())],
    }
    if rules:
        base.update(rules)
    return base


records = {
    "Investigation": obj("Investigation", {
        "id": ref("uuid"), "case_id": ref("uuid"), "sample_id": ref("uuid"),
        "latest_run_id": {"anyOf": [ref("uuid"), {"type": "null"}]},
        "status": ref("investigation_status"), "coverage_status": {"enum": ["not_run", "partial", "complete", "unknown"]},
        "created_at": ref("timestamp"), "updated_at": ref("timestamp"),
    }),
    "AnalysisRun": obj("AnalysisRun", {
        "id": ref("uuid"), "case_id": ref("uuid"), "sample_id": ref("uuid"), "investigation_id": ref("uuid"),
        "status": ref("stage_result"), "analyzer_profile": string(minLength=1),
        "tool_versions": {"type": "object", "additionalProperties": string()},
        "sandbox_profile": {"type": ["string", "null"]}, "trace_id": string(minLength=1),
        "started_at": {"anyOf": [ref("timestamp"), {"type": "null"}]},
        "ended_at": {"anyOf": [ref("timestamp"), {"type": "null"}]},
        "created_at": ref("timestamp"),
    }),
    "Finding": obj("Finding", {
        "id": ref("uuid"), "case_id": ref("uuid"), "run_id": ref("uuid"),
        "rule_id": string(minLength=1), "title": string(minLength=1),
        "observation_kind": ref("observation_kind"),
        "status": {"enum": ["supported", "hypothesis", "retracted"]},
        "severity": ref("severity"), "confidence": ref("confidence"),
        "evidence_ids": ref("uuid_list"), "tool_version": string(minLength=1),
        "created_at": ref("timestamp"), "limitations": ref("strings"),
        "explanation": string(),
    }, rules={"allOf": [{"if": {"properties": {"observation_kind": {"const": "observed"}}, "required": ["observation_kind"]},
                         "then": {"properties": {"evidence_ids": {"minItems": 1}}}}]}),
    "Evidence": obj("Evidence", {
        "id": ref("uuid"), "case_id": ref("uuid"), "run_id": ref("uuid"),
        "kind": string(minLength=1), "observation_kind": ref("observation_kind"),
        "sha256": ref("sha256"), "byte_length": {"type": "integer", "minimum": 0},
        "mime": string(minLength=1), "object_key": string(minLength=1),
        "source_tool": string(minLength=1), "tool_version": string(minLength=1),
        "source_locator": {"type": "object", "additionalProperties": {"type": ["string", "number", "boolean"]}},
        "chain_event_id": {"anyOf": [ref("uuid"), {"type": "null"}]},
        "validation_result": {"enum": ["verified", "unverified", "failed"]},
        "created_at": ref("timestamp"),
    }),
    "IOC": obj("IOC", {
        "id": ref("uuid"), "case_id": ref("uuid"), "run_id": ref("uuid"),
        "kind": {"enum": ["url", "domain", "ip", "hash", "certificate"]},
        "canonical_value": string(minLength=1), "source_kind": ref("observation_kind"),
        "evidence_ids": ref("uuid_list"), "first_seen": ref("timestamp"),
        "verification_status": {"enum": ["unverified", "verified", "disputed"]},
    }),
    "Certificate": obj("Certificate", {
        "id": ref("uuid"), "case_id": ref("uuid"), "run_id": ref("uuid"), "sample_id": ref("uuid"),
        "scheme": string(minLength=1), "fingerprint_sha256": ref("sha256"),
        "subject": string(), "issuer": string(), "verification_status": {"enum": ["valid", "invalid", "unknown"]},
        "evidence_ids": ref("uuid_list"), "created_at": ref("timestamp"),
    }),
    "Library": obj("Library", {
        "id": ref("uuid"), "case_id": ref("uuid"), "run_id": ref("uuid"), "sample_id": ref("uuid"),
        "name": string(minLength=1), "purl": {"type": ["string", "null"]},
        "version": {"type": ["string", "null"]}, "detection_confidence": ref("confidence"),
        "evidence_ids": ref("uuid_list"), "created_at": ref("timestamp"),
    }),
    "UIState": obj("UIState", {
        "id": ref("uuid"), "case_id": ref("uuid"), "run_id": ref("uuid"),
        "state_hash": ref("sha256"), "activity": string(),
        "screenshot_evidence_id": {"anyOf": [ref("uuid"), {"type": "null"}]},
        "ui_xml_evidence_id": {"anyOf": [ref("uuid"), {"type": "null"}]},
        "captured_at": ref("timestamp"), "coverage_status": ref("stage_result"),
    }),
    "BehaviorEvent": obj("BehaviorEvent", {
        "id": ref("uuid"), "case_id": ref("uuid"), "run_id": ref("uuid"),
        "event_type": string(minLength=1), "timestamp": ref("timestamp"),
        "source": string(minLength=1), "observation_kind": ref("observation_kind"),
        "evidence_ids": ref("uuid_list"), "payload": {"type": "object"},
    }, rules={"allOf": [{"if": {"properties": {"observation_kind": {"const": "observed"}}, "required": ["observation_kind"]},
                         "then": {"properties": {"evidence_ids": {"minItems": 1}}}}]}),
    "RiskAssessment": obj("RiskAssessment", {
        "id": ref("uuid"), "case_id": ref("uuid"), "run_id": ref("uuid"),
        "score": {"type": "integer", "minimum": 0, "maximum": 100},
        "severity": ref("severity"), "confidence": ref("confidence"),
        "model_version": string(minLength=1), "limitations": ref("strings"),
        "factors": {"type": "array", "items": {"type": "object", "additionalProperties": False,
            "properties": {"name": string(minLength=1), "points": {"type": "integer"}, "evidence_ids": ref("uuid_list")},
            "required": ["name", "points", "evidence_ids"]}},
        "created_at": ref("timestamp"),
    }),
}

SCHEMAS.mkdir(parents=True, exist_ok=True)
for name, schema in records.items():
    (SCHEMAS / f"{name}.json").write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")


def as_openapi_schema(name, schema):
    """Make document-local JSON Schema references resolve inside OpenAPI."""
    value = json.loads(json.dumps(schema))
    value.pop("$id", None)
    value.pop("$schema", None)

    def rewrite(item):
        if isinstance(item, dict):
            for key, nested in item.items():
                if key == "$ref" and isinstance(nested, str) and nested.startswith("#/$defs/"):
                    item[key] = f"#/components/schemas/{name}/$defs/{nested.split('/')[-1]}"
                else:
                    rewrite(nested)
        elif isinstance(item, list):
            for nested in item:
                rewrite(nested)

    rewrite(value)
    return value


openapi = {
    "openapi": "3.1.0",
    "info": {"title": "GARUD-AI Phase 0 Contract Preview", "version": VERSION,
             "description": "Synthetic, read-only fixture routes are runnable. Phase 1 routes are contractual only."},
    "servers": [{"url": "http://localhost:8000"}],
    "components": {
        "securitySchemes": {"PreviewBearer": {"type": "http", "scheme": "bearer", "description": "Phase 0 fixture token only; real login is Phase 1."}},
        "schemas": {name: as_openapi_schema(name, schema) for name, schema in records.items()},
    },
    "paths": {
        "/health": {"get": {"summary": "Mock liveness", "responses": {"200": {"description": "Healthy synthetic preview"}}}},
        "/api/v1/auth/login": {"post": {"summary": "Phase 1 contract: investigator login", "x-phase": "01", "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "required": ["email", "password"], "properties": {"email": {"type": "string", "format": "email"}, "password": {"type": "string"}}}}}}, "responses": {"200": {"description": "Token/session envelope"}, "401": {"description": "Invalid credentials"}}}},
        "/api/v1/investigations": {"get": {"summary": "Phase 1 contract: list owned investigations", "x-phase": "01", "security": [{"PreviewBearer": []}], "responses": {"200": {"description": "Paginated investigation envelopes"}, "401": {"description": "Unauthorized"}}}, "post": {"summary": "Phase 1 contract: queue investigation", "x-phase": "01", "security": [{"PreviewBearer": []}], "responses": {"202": {"description": "Queued run"}, "401": {"description": "Unauthorized"}, "409": {"description": "Idempotency collision"}}}},
    },
}

def read_route(suffix, summary, response_schema):
    return {"get": {"summary": summary, "x-phase": "00", "security": [{"PreviewBearer": []}],
                    "parameters": [{"in": "path", "name": "investigation_id", "required": True, "schema": {"type": "string", "format": "uuid"}}],
                    "responses": {"200": {"description": "Synthetic fixture envelope", "content": {"application/json": {"schema": {"type": "object", "required": ["data", "meta"], "properties": {"data": response_schema, "meta": {"type": "object", "required": ["trace_id"], "properties": {"trace_id": {"type": "string"}}}}}}}},
                                  "401": {"description": "Unauthorized", "content": {"application/problem+json": {"schema": {"type": "object"}}}},
                                  "404": {"description": "Unknown synthetic ID"}}}}

openapi["paths"]["/api/v1/investigations/{investigation_id}"] = read_route("", "Read synthetic investigation", {"$ref": "#/components/schemas/Investigation"})
openapi["paths"]["/api/v1/investigations/{investigation_id}/findings"] = read_route("findings", "Read synthetic findings", {"type": "array", "items": {"$ref": "#/components/schemas/Finding"}})
# Evidence API uses a public projection; the object store key remains internal.
evidence_public = {k: v for k, v in records["Evidence"].items() if k not in ("$id",)}
evidence_public = json.loads(json.dumps(evidence_public))
evidence_public["properties"].pop("object_key")
evidence_public["required"].remove("object_key")
openapi["components"]["schemas"]["EvidencePublic"] = as_openapi_schema("EvidencePublic", evidence_public)
openapi["paths"]["/api/v1/investigations/{investigation_id}/evidence"] = read_route("evidence", "Read synthetic evidence metadata", {"type": "array", "items": {"$ref": "#/components/schemas/EvidencePublic"}})

(ROOT / "openapi.yaml").write_text(yaml.safe_dump(openapi, sort_keys=False, allow_unicode=True), encoding="utf-8")
