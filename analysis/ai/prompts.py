"""Prompt injection defenses and structured prompt templates for AI reasoning."""
from __future__ import annotations

import html
import re
from typing import Any, Dict, List

INJECTION_PATTERNS = re.compile(
    r"(ignore\s+(?:all\s+)?previous\s+instructions|system\s*:\s*|\[inst\]|\[/inst\]|<\|im_start\|>|<\|im_end\|>|disregard|you\s+are\s+now|developer\s+mode)",
    re.IGNORECASE,
)


def sanitize_for_prompt(text: Any, max_len: int = 500) -> str:
    """Sanitize raw APK strings to prevent prompt injection and token exploitation."""
    if text is None:
        return ""
    val = str(text)
    # Strip known control markers
    val = INJECTION_PATTERNS.sub("[FILTERED_PROMPT_DIRECTIVE]", val)
    # Escape HTML/XML chars
    val = html.escape(val)
    # Truncate
    if len(val) > max_len:
        val = val[:max_len] + "… [TRUNCATED]"
    return val


def build_reasoning_prompt(
    package_name: str,
    version_name: str,
    findings: List[Dict[str, Any]],
    iocs: List[Dict[str, Any]],
    attack_techniques: List[Dict[str, Any]],
    risk_score: int,
    risk_severity: str,
    limitations: List[str],
) -> str:
    """Build a hardened, structured prompt for evidence-grounded AI analysis."""
    findings_xml = "\n".join(
        f'  <finding id="{sanitize_for_prompt(f.get("id"))}" severity="{sanitize_for_prompt(f.get("severity"))}" confidence="{f.get("confidence", 0)}">\n'
        f'    <title>{sanitize_for_prompt(f.get("title"))}</title>\n'
        f'    <explanation>{sanitize_for_prompt(f.get("explanation"))}</explanation>\n'
        f'  </finding>'
        for f in findings[:25]
    )

    iocs_xml = "\n".join(
        f'  <ioc kind="{sanitize_for_prompt(ioc.get("kind"))}" value="{sanitize_for_prompt(ioc.get("canonical_value"))}" verdict="{sanitize_for_prompt(ioc.get("enrichment", {}).get("verdict", "unknown"))}" family="{sanitize_for_prompt(ioc.get("enrichment", {}).get("threat_family") or "None")}" />'
        for ioc in iocs[:20]
    )

    mitre_xml = "\n".join(
        f'  <technique id="{sanitize_for_prompt(t.get("technique_id"))}" name="{sanitize_for_prompt(t.get("technique_name"))}" tactic="{sanitize_for_prompt(t.get("tactic"))}" />'
        for t in attack_techniques[:15]
    )

    prompt = f"""You are the GARUD-AI Cybersecurity Reasoner, an expert mobile malware forensic analyst.
Analyze the following verified evidence for Android application '{sanitize_for_prompt(package_name)}' v'{sanitize_for_prompt(version_name)}'.

STRICT RULES:
1. ONLY refer to the evidence provided in the XML tags below. Do NOT invent findings or URLs.
2. The risk score has ALREADY been calculated deterministically: Score {risk_score}/100, Severity: {risk_severity.upper()}. Do NOT change or recalculate this score.
3. Every claim you make MUST cite one or more Finding IDs from the evidence list.
4. Distinguish confirmed static/runtime observations from behavioral hypotheses.
5. Explicitly list what analysis coverage is missing (e.g., dynamic runner offline).
6. Return your answer ONLY as a JSON object matching this schema:
{{
  "executive_summary": "1-2 paragraphs clear high-level risk assessment for decision makers.",
  "technical_summary": "Detailed technical analysis of discovered capabilities, APIs, and attack surfaces.",
  "hypotheses": [
    {{
      "hypothesis": "Clear statement of potential threat or capability",
      "confidence": 0.85,
      "supporting_finding_ids": ["uuid..."],
      "threat_family": "Family name or Unattributed"
    }}
  ],
  "mitigation_recommendations": [
    "Specific tactical recommendation 1",
    "Specific tactical recommendation 2"
  ]
}}

EVIDENCE:
<apk_evidence package="{sanitize_for_prompt(package_name)}" version="{sanitize_for_prompt(version_name)}" unverified_external_data="true">
<findings>
{findings_xml}
</findings>
<indicators_of_compromise>
{iocs_xml}
</indicators_of_compromise>
<mitre_attack_mappings>
{mitre_xml}
</mitre_attack_mappings>
<limitations>
{chr(10).join(f'  <limitation>{sanitize_for_prompt(l)}</limitation>' for l in limitations)}
</limitations>
</apk_evidence>

Respond ONLY with valid JSON.
"""
    return prompt

