"""Local LLM client integrating with Ollama, with schema enforcement and graceful offline fallback."""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from analysis.ai.deterministic_reasoner import generate_deterministic_insights
from analysis.ai.prompts import build_reasoning_prompt

logger = logging.getLogger(__name__)

DEFAULT_OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://ollama:11434")
DEFAULT_OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "mistral")


def get_ollama_status(host: str = DEFAULT_OLLAMA_HOST, timeout: float = 3.0) -> Dict[str, Any]:
    """Check Ollama service health and query installed models."""
    try:
        url = f"{host.rstrip('/')}/api/tags"
        req = urllib.request.Request(url, headers={"User-Agent": "GARUD-AI/1.0"}, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                body = json.loads(resp.read().decode("utf-8"))
                models = [m.get("name") for m in body.get("models", [])]
                return {
                    "available": True,
                    "host": host,
                    "models": models,
                    "default_model": DEFAULT_OLLAMA_MODEL,
                }
    except Exception as exc:
        logger.debug("Ollama is not reachable at %s: %s", host, exc)

    return {
        "available": False,
        "host": host,
        "models": [],
        "default_model": DEFAULT_OLLAMA_MODEL,
        "reason": "Ollama service offline or host unreachable",
    }


def query_ollama_chat(
    prompt: str,
    model: str = DEFAULT_OLLAMA_MODEL,
    host: str = DEFAULT_OLLAMA_HOST,
    timeout: float = 30.0,
) -> Optional[Dict[str, Any]]:
    """Query local Ollama instance for structured JSON reasoning."""
    url = f"{host.rstrip('/')}/api/generate"
    payload = {
        "model": model,
        "prompt": prompt,
        "format": "json",
        "stream": False,
        "options": {
            "temperature": 0.2,
            "top_p": 0.9,
            "num_predict": 1024,
        },
    }

    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "GARUD-AI/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                raw_resp = json.loads(resp.read().decode("utf-8"))
                response_text = raw_resp.get("response", "{}")
                parsed = json.loads(response_text)
                return parsed
    except Exception as exc:
        logger.warning("Ollama query failed (%s); engaging deterministic reasoning fallback: %s", model, exc)
        return None

    return None


def generate_ai_insights(
    package_name: str,
    version_name: str,
    findings: List[Dict[str, Any]],
    iocs: List[Dict[str, Any]],
    attack_techniques: List[Dict[str, Any]],
    risk_score: int,
    risk_severity: str,
    limitations: List[str],
    preferred_model: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate evidence-grounded AI insights, using Ollama if available or deterministic engine as fallback."""
    model_name = preferred_model or DEFAULT_OLLAMA_MODEL
    status = get_ollama_status()

    if status.get("available") and (model_name in status.get("models", []) or not status.get("models")):
        prompt = build_reasoning_prompt(
            package_name=package_name,
            version_name=version_name,
            findings=findings,
            iocs=iocs,
            attack_techniques=attack_techniques,
            risk_score=risk_score,
            risk_severity=risk_severity,
            limitations=limitations,
        )

        llm_output = query_ollama_chat(prompt, model=model_name)
        if llm_output and "executive_summary" in llm_output:
            return {
                "model_used": f"ollama/{model_name}",
                "is_llm_generated": True,
                "executive_summary": llm_output.get("executive_summary", ""),
                "technical_summary": llm_output.get("technical_summary", ""),
                "hypotheses": llm_output.get("hypotheses", []),
                "mitigation_recommendations": llm_output.get("mitigation_recommendations", []),
                "limitations": limitations,
            }

    # Deterministic fallback
    return generate_deterministic_insights(
        package_name=package_name,
        version_name=version_name,
        findings=findings,
        iocs=iocs,
        attack_techniques=attack_techniques,
        risk_score=risk_score,
        risk_severity=risk_severity,
        limitations=limitations,
    )

