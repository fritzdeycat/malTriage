from __future__ import annotations
import json
import logging
import re
from datetime import datetime, timezone

from openai import OpenAI

from ..models.static_result import StaticAnalysisResult
from ..models.mitre_mapping import MitreMapping, TechniqueHit
from .. import attack_bundle
from ..config import Config
from ..llm_client import chat_complete

logger = logging.getLogger(__name__)

_SYSTEM = (
    "You are a malware analyst specializing in MITRE ATT&CK framework mapping. "
    "Given static analysis findings from a suspicious binary, identify the most relevant techniques. "
    "Rules: output ONLY a JSON array, no other text. Include 3-10 techniques. "
    "Only use technique IDs from the provided valid list. "
    "Confidence 0.0-1.0 (>0.7 strong, 0.4-0.7 moderate, <0.4 weak). "
    "Rationale must reference specific evidence from the IOC summary. "
    'Format: [{"technique_id": "T1234", "confidence": 0.85, "rationale": "..."}]'
)

_JSON_RE = re.compile(r"```(?:json)?\s*([\s\S]+?)```", re.MULTILINE)


class MitreMapperAgent:
    def __init__(self, client: OpenAI, config: Config) -> None:
        self._client = client
        self._config = config

    def map(self, result: StaticAnalysisResult) -> MitreMapping:
        valid_ids = attack_bundle.get_all_technique_ids()
        ioc_summary = self._build_ioc_summary(result)
        user_prompt = self._build_user_prompt(ioc_summary, valid_ids)
        raw = chat_complete(self._client, self._config.model_mitre_mapper, _SYSTEM, user_prompt)
        hits = self._parse_and_enrich(raw, set(valid_ids))
        tactics = tuple(sorted({t.tactic for t in hits}))
        return MitreMapping(
            techniques=tuple(hits),
            tactics_summary=tactics,
            llm_model=self._config.model_mitre_mapper,
            mapping_timestamp=datetime.now(timezone.utc).isoformat(),
        )

    def _build_ioc_summary(self, result: StaticAnalysisResult) -> str:
        lines = [
            f"FILE: {result.file_name} ({result.file_size} bytes)",
            f"TYPE: {result.file_type}",
            f"SHA256: {result.sha256}",
            f"ENTROPY: {result.entropy_overall:.2f}",
            "",
        ]
        if result.yara_matches:
            lines.append("YARA MATCHES:")
            for m in result.yara_matches:
                lines.append(f"  - {m.rule_name} [{', '.join(m.tags)}]")
            lines.append("")
        if result.imports:
            lines.append("IMPORTS:")
            for imp in result.imports[:10]:
                funcs = ", ".join(imp.function_names[:8])
                lines.append(f"  {imp.dll_name}: {funcs}")
            lines.append("")
        if result.sections:
            lines.append("SECTIONS (entropy):")
            for s in result.sections:
                lines.append(f"  {s.name}: {s.entropy:.2f}")
            lines.append("")
        if result.strings:
            lines.append("NOTABLE STRINGS (top 30):")
            for s in result.strings[:30]:
                lines.append(f"  {s}")
        if result.disassembly_snippet:
            lines.append("")
            lines.append("ENTRY POINT DISASM (first 10 insns):")
            for d in result.disassembly_snippet[:10]:
                lines.append(f"  0x{d.address:x}: {d.mnemonic} {d.op_str}")
        return "\n".join(lines)

    def _build_user_prompt(self, ioc_summary: str, valid_ids: list[str]) -> str:
        sampled = ", ".join(valid_ids[:80]) + " ... (any valid ATT&CK Enterprise ID)"
        return (
            f"IOC SUMMARY:\n{ioc_summary}\n\n"
            f"VALID IDs (sample): {sampled}\n\n"
            "Map the IOCs to ATT&CK techniques. Return JSON array only."
        )

    def _parse_and_enrich(self, raw: str, valid_set: set[str]) -> list[TechniqueHit]:
        cleaned = raw.strip()
        match = _JSON_RE.search(cleaned)
        if match:
            cleaned = match.group(1).strip()
        try:
            data = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            logger.warning("LLM returned invalid JSON: %s | raw: %.200s", exc, raw)
            return []
        hits: list[TechniqueHit] = []
        for item in data:
            tid = item.get("technique_id", "")
            if tid not in valid_set:
                logger.debug("Skipping invalid technique ID: %s", tid)
                continue
            tactics = attack_bundle.get_tactics_for_technique(tid)
            hits.append(TechniqueHit(
                tactic=tactics[0] if tactics else "Unknown",
                technique_id=tid,
                technique_name=attack_bundle.get_technique_name(tid),
                confidence=float(item.get("confidence", 0.5)),
                rationale=str(item.get("rationale", "")),
                url=attack_bundle.get_technique_url(tid),
            ))
        return sorted(hits, key=lambda x: x.confidence, reverse=True)
