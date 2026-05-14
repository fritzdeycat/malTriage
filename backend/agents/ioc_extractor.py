from __future__ import annotations
import json
import logging
import re
from dataclasses import dataclass

from openai import OpenAI

from ..models.static_result import StaticAnalysisResult
from ..config import Config
from ..llm_client import chat_complete

logger = logging.getLogger(__name__)

_SYSTEM = (
    "You are a malware analyst extracting indicators of compromise (IOCs) from static analysis data. "
    "Return ONLY valid JSON — no markdown, no explanation.\n\n"
    "RULES:\n"
    "- Only include IOCs with evidence in the provided strings/imports.\n"
    "- Do NOT fabricate IPs, domains, or paths.\n"
    "- Use plain ASCII only.\n\n"
    'OUTPUT: {"ips": [...], "domains": [...], "urls": [...], '
    '"registry_keys": [...], "file_paths": [...], "mutexes": [...], "emails": [...]}'
)

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)"
    r"+(?:com|net|org|io|ru|cn|de|uk|info|biz|xyz|top|onion)\b"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]{6,120}")
_REG_RE = re.compile(
    r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\x00\n\"]{4,80}"
)
_PATH_RE = re.compile(r"[A-Za-z]:\\[^\x00\n\"]{4,80}")
_MUTEX_RE = re.compile(r"(?i)(?:mutex|global\\|local\\)[^\x00\n\"]{3,40}")


@dataclass
class IocReport:
    ips: list[str]
    domains: list[str]
    urls: list[str]
    registry_keys: list[str]
    file_paths: list[str]
    mutexes: list[str]
    emails: list[str]


class IocExtractorAgent:
    """Combine regex fast-pass + LLM enrichment to extract IOCs from static strings."""

    def __init__(self, client: OpenAI, config: Config) -> None:
        self._client = client
        self._config = config

    def extract(self, result: StaticAnalysisResult) -> IocReport:
        strings_sample = "\n".join(result.strings[:300])
        regex_iocs = self._regex_pass(strings_sample)
        llm_iocs = self._llm_pass(result, strings_sample)
        return IocReport(
            ips=_dedup(regex_iocs["ips"] + llm_iocs.get("ips", [])),
            domains=_dedup(regex_iocs["domains"] + llm_iocs.get("domains", [])),
            urls=_dedup(regex_iocs["urls"] + llm_iocs.get("urls", [])),
            registry_keys=_dedup(regex_iocs["registry_keys"] + llm_iocs.get("registry_keys", [])),
            file_paths=_dedup(regex_iocs["file_paths"] + llm_iocs.get("file_paths", [])),
            mutexes=_dedup(regex_iocs["mutexes"] + llm_iocs.get("mutexes", [])),
            emails=_dedup(llm_iocs.get("emails", [])),
        )

    def _regex_pass(self, text: str) -> dict[str, list[str]]:
        return {
            "ips": _IP_RE.findall(text),
            "domains": _DOMAIN_RE.findall(text),
            "urls": _URL_RE.findall(text),
            "registry_keys": _REG_RE.findall(text),
            "file_paths": _PATH_RE.findall(text),
            "mutexes": _MUTEX_RE.findall(text),
        }

    def _llm_pass(self, result: StaticAnalysisResult, strings_sample: str) -> dict:
        imports_str = ", ".join(
            f"{i.dll_name}::{i.function_name}" for i in result.imports[:30]
        )
        prompt = (
            f"File: {result.file_name} | Type: {result.file_type}\n"
            f"Imports: {imports_str}\n\n"
            f"Strings (first 300):\n{strings_sample[:3000]}"
        )
        try:
            raw = chat_complete(
                self._client, self._config.model_ioc_extractor, _SYSTEM, prompt,
                temperature=0.0, preset=self._config.llm_preset,
            )
            return json.loads(raw)
        except Exception as exc:
            logger.warning("IOC LLM pass failed: %s", exc)
            return {}


def _dedup(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        key = item.strip().lower()
        if key and key not in seen:
            seen.add(key)
            out.append(item.strip())
    return out
