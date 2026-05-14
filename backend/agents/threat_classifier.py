from __future__ import annotations
import json
import logging
from dataclasses import dataclass

from openai import OpenAI

from ..models.static_result import StaticAnalysisResult
from ..models.mitre_mapping import MitreMapping
from ..config import Config
from ..llm_client import chat_complete

logger = logging.getLogger(__name__)

_SYSTEM = (
    "You are a malware analyst classifying a sample. "
    "Return ONLY valid JSON — no markdown, no explanation.\n\n"
    "RULES:\n"
    "- Base classification strictly on evidence provided.\n"
    "- Use plain ASCII only.\n"
    "- severity must be one of: critical, high, medium, low, unknown.\n"
    "- family must be a known malware family name or 'unknown'.\n"
    "- category must be one of: ransomware, trojan, rat, backdoor, dropper, "
    "loader, infostealer, worm, rootkit, adware, coinminer, pua, unknown.\n\n"
    'OUTPUT: {"severity": "...", "family": "...", "category": "...", '
    '"confidence": 0.0, "reasoning": "..."}'
)

_HIGH_ENTROPY = 7.2
_RANSOM_KEYWORDS = frozenset(["ransom", "encrypt", "decrypt", "bitcoin", "wallet", "files locked"])
_RAT_KEYWORDS = frozenset(["keylog", "screenshot", "webcam", "remote shell", "reverse shell"])
_MINER_KEYWORDS = frozenset(["xmrig", "monero", "stratum", "hashrate", "miner"])
_SUSPICIOUS_IMPORTS = frozenset([
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
    "SetWindowsHookEx", "GetAsyncKeyState", "CryptEncrypt",
])


@dataclass
class ThreatClassification:
    severity: str
    family: str
    category: str
    confidence: float
    reasoning: str


class ThreatClassifierAgent:
    """Classify malware severity, family, and category using heuristics + LLM."""

    def __init__(self, client: OpenAI, config: Config) -> None:
        self._client = client
        self._config = config

    def classify(
        self, result: StaticAnalysisResult, mapping: MitreMapping
    ) -> ThreatClassification:
        hint = self._heuristic_hint(result)
        return self._llm_classify(result, mapping, hint)

    def _heuristic_hint(self, result: StaticAnalysisResult) -> str:
        strings_lower = " ".join(result.strings[:200]).lower()
        yara_names = " ".join(m.rule_name.lower() for m in result.yara_matches)
        hints: list[str] = []

        if result.entropy_overall >= _HIGH_ENTROPY:
            hints.append("Very high entropy suggests packing or encryption.")
        if any(kw in strings_lower or kw in yara_names for kw in _RANSOM_KEYWORDS):
            hints.append("Ransomware indicators (encrypt/ransom keywords).")
        if any(kw in strings_lower or kw in yara_names for kw in _RAT_KEYWORDS):
            hints.append("RAT indicators (keylog/screenshot/remote shell).")
        if any(kw in strings_lower or kw in yara_names for kw in _MINER_KEYWORDS):
            hints.append("Coinminer indicators.")

        found = [i.function_name for i in result.imports if i.function_name in _SUSPICIOUS_IMPORTS]
        if found:
            hints.append(f"Suspicious imports: {', '.join(found)}.")

        return " ".join(hints) if hints else "No strong heuristic signals."

    def _llm_classify(
        self,
        result: StaticAnalysisResult,
        mapping: MitreMapping,
        hint: str,
    ) -> ThreatClassification:
        techniques = ", ".join(
            f"{t.technique_id} {t.technique_name}" for t in mapping.techniques[:8]
        )
        yara_hits = ", ".join(m.rule_name for m in result.yara_matches) or "None"
        imports_str = ", ".join(i.function_name for i in result.imports[:20])
        prompt = (
            f"File: {result.file_name} | Type: {result.file_type}\n"
            f"Entropy: {result.entropy_overall:.2f}/8.0\n"
            f"YARA hits: {yara_hits}\n"
            f"ATT&CK techniques: {techniques}\n"
            f"Tactics: {', '.join(mapping.tactics_summary)}\n"
            f"Key imports: {imports_str}\n"
            f"Heuristic hints: {hint}"
        )
        try:
            raw = chat_complete(
                self._client, self._config.model_threat_classifier, _SYSTEM, prompt,
                temperature=0.05, preset=self._config.llm_preset,
            )
            data = json.loads(raw)
            return ThreatClassification(
                severity=data.get("severity", "unknown"),
                family=data.get("family", "unknown"),
                category=data.get("category", "unknown"),
                confidence=float(data.get("confidence", 0.0)),
                reasoning=str(data.get("reasoning", "")),
            )
        except Exception as exc:
            logger.warning("ThreatClassifier LLM failed: %s", exc)
            return ThreatClassification(
                severity="unknown", family="unknown", category="unknown",
                confidence=0.0, reasoning=f"Classification failed: {exc}",
            )
