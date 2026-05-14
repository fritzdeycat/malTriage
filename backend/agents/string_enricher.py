from __future__ import annotations
import json
import logging
from dataclasses import dataclass, field

from openai import OpenAI

from ..models.static_result import StaticAnalysisResult
from ..config import Config
from ..llm_client import chat_complete

logger = logging.getLogger(__name__)

_SYSTEM = (
    "You are a malware analyst annotating extracted strings from a binary. "
    "Return ONLY valid JSON — no markdown, no explanation.\n\n"
    "RULES:\n"
    "- Only annotate strings that appear in the provided list.\n"
    "- Use plain ASCII only.\n"
    "- suspicious list must be a subset of the strings list.\n\n"
    'OUTPUT: {"annotations": {"<string>": "<one-line explanation>"}, '
    '"suspicious": ["<string>", ...]}'
)

_AUTO_SUSPICIOUS = (
    "cmd.exe", "powershell", "regsvr32", "wscript", "cscript",
    "net user", "net localgroup", "schtasks", "bcdedit",
    "vssadmin", "wmic", "mshta", "rundll32",
)


@dataclass
class StringEnrichment:
    strings: list[str]
    annotations: dict[str, str] = field(default_factory=dict)
    suspicious: list[str] = field(default_factory=list)


class StringEnricherAgent:
    """Annotate and flag suspicious strings extracted from a binary."""

    def __init__(self, client: OpenAI, config: Config) -> None:
        self._client = client
        self._config = config

    def enrich(self, result: StaticAnalysisResult) -> StringEnrichment:
        strings = list(result.strings[:150])
        annotations, llm_suspicious = self._llm_annotate(result.file_name, strings)
        auto_flagged = [
            s for s in strings
            if any(kw in s.lower() for kw in _AUTO_SUSPICIOUS)
        ]
        suspicious = _dedup(llm_suspicious + auto_flagged)
        return StringEnrichment(strings=strings, annotations=annotations, suspicious=suspicious)

    def _llm_annotate(
        self, file_name: str, strings: list[str]
    ) -> tuple[dict[str, str], list[str]]:
        strings_block = "\n".join(f"  {s}" for s in strings[:100])
        prompt = (
            f"File: {file_name}\n\n"
            f"Strings:\n{strings_block}\n\n"
            "Annotate only the interesting ones (skip benign Windows API strings, "
            "version info, common DLL names). Flag suspicious ones."
        )
        try:
            raw = chat_complete(
                self._client, self._config.model_string_enricher, _SYSTEM, prompt,
                temperature=0.05, preset=self._config.llm_preset,
            )
            data = json.loads(raw)
            return data.get("annotations", {}), data.get("suspicious", [])
        except Exception as exc:
            logger.warning("StringEnricher LLM failed: %s", exc)
            return {}, []


def _dedup(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
