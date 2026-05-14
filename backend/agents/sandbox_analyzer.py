from __future__ import annotations
import json
import logging
from dataclasses import dataclass, field

from openai import OpenAI

from ..models.static_result import StaticAnalysisResult
from ..models.mitre_mapping import MitreMapping
from ..config import Config
from ..llm_client import chat_complete

logger = logging.getLogger(__name__)

_SYSTEM = (
    "You are a senior malware analyst predicting dynamic/sandbox behavior from static analysis. "
    "Return ONLY valid JSON — no markdown, no explanation.\n\n"
    "RULES:\n"
    "- Predict ONLY behaviors inferable from the provided static evidence.\n"
    "- Use plain ASCII only.\n"
    "- Do NOT invent IOCs not present in the data.\n\n"
    'OUTPUT: {"behaviors": [...], "network_activity": [...], '
    '"persistence_mechanisms": [...], "confidence": 0.0, "notes": "..."}'
)


@dataclass
class SandboxPrediction:
    behaviors: list[str] = field(default_factory=list)
    network_activity: list[str] = field(default_factory=list)
    persistence_mechanisms: list[str] = field(default_factory=list)
    confidence: float = 0.0
    notes: str = ""


class SandboxAnalyzerAgent:
    """Predict likely dynamic behaviors from static evidence.

    Intentionally conservative — predictions labeled as inferences, not facts.
    When real sandbox integration is added (ANY.RUN, Cape, Cuckoo), replace or
    supplement _llm_predict() with live results; the pipeline interface stays stable.
    """

    def __init__(self, client: OpenAI, config: Config) -> None:
        self._client = client
        self._config = config

    def predict(
        self, result: StaticAnalysisResult, mapping: MitreMapping
    ) -> SandboxPrediction:
        return self._llm_predict(result, mapping)

    def _llm_predict(
        self, result: StaticAnalysisResult, mapping: MitreMapping
    ) -> SandboxPrediction:
        techniques = ", ".join(
            f"{t.technique_id} {t.technique_name}" for t in mapping.techniques[:10]
        )
        yara_hits = ", ".join(m.rule_name for m in result.yara_matches) or "None"
        imports_str = ", ".join(
            f"{i.dll_name}::{i.function_name}" for i in result.imports[:30]
        )
        strings_sample = " | ".join(result.strings[:50])
        prompt = (
            f"File: {result.file_name} | Type: {result.file_type}\n"
            f"Entropy: {result.entropy_overall:.2f}/8.0\n"
            f"YARA hits: {yara_hits}\n"
            f"ATT&CK techniques: {techniques}\n"
            f"Tactics: {', '.join(mapping.tactics_summary)}\n"
            f"Imports: {imports_str}\n"
            f"String sample: {strings_sample[:1500]}\n\n"
            "Predict the most likely runtime behaviors based ONLY on the above evidence."
        )
        try:
            raw = chat_complete(
                self._client, self._config.model_sandbox_analyzer, _SYSTEM, prompt,
                temperature=0.1, preset=self._config.llm_preset,
            )
            data = json.loads(raw)
            return SandboxPrediction(
                behaviors=data.get("behaviors", []),
                network_activity=data.get("network_activity", []),
                persistence_mechanisms=data.get("persistence_mechanisms", []),
                confidence=float(data.get("confidence", 0.0)),
                notes=str(data.get("notes", "")),
            )
        except Exception as exc:
            logger.warning("SandboxAnalyzer LLM failed: %s", exc)
            return SandboxPrediction(notes=f"Prediction failed: {exc}")
