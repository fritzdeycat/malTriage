from __future__ import annotations
import os
from dataclasses import dataclass
from pathlib import Path
from dotenv import load_dotenv
load_dotenv()

@dataclass(frozen=True)
class Config:
    llm_provider: str        # "lmstudio" | "anthropic"
    llm_base_url: str        # "http://localhost:1234/v1" for LM Studio
    llm_model: str           # default model — fallback for all stages
    llm_api_key: str         # "lm-studio" for local; real key for anthropic
    anthropic_api_key: str | None
    yara_rules_dir: str
    attack_bundle_path: str
    upload_max_bytes: int
    job_ttl_seconds: int
    pdf_tool_name: str
    pdf_tool_version: str
    # Per-stage model overrides — default to llm_model when not set via env
    model_mitre_mapper: str = ""      # reasoning model recommended (ATT&CK mapping)
    model_report_generator: str = ""  # verbose/creative model recommended
    model_ioc_extractor: str = ""     # fast small model fine (regex+JSON)
    model_threat_classifier: str = "" # reasoning model recommended
    model_string_enricher: str = ""   # fast small model fine
    model_sandbox_analyzer: str = ""  # reasoning model recommended
    # LM Studio preset identifier — applied to all LLM calls
    llm_preset: str = ""              # e.g. "@local:mal-triage" — empty = no preset


def load_config() -> Config:
    provider = os.environ.get("LLM_PROVIDER", "lmstudio")

    if provider == "lmstudio":
        base_url = os.environ.get("LLM_BASE_URL", "http://localhost:1234/v1")
        api_key = os.environ.get("LLM_API_KEY", "lm-studio")
    else:
        base_url = "https://api.anthropic.com"
        api_key = os.environ["ANTHROPIC_API_KEY"]

    default_rules_dir = str(Path(__file__).parent / "yara_rules")
    default_bundle = str(Path(__file__).parent / "attack_data" / "enterprise-attack.json")

    default_model = os.environ["LLM_MODEL"]

    return Config(
        llm_provider=provider,
        llm_base_url=base_url,
        llm_model=default_model,
        llm_api_key=api_key,
        anthropic_api_key=os.environ.get("ANTHROPIC_API_KEY"),
        yara_rules_dir=os.environ.get("YARA_RULES_DIR", default_rules_dir),
        attack_bundle_path=os.environ.get("ATTACK_BUNDLE_PATH", default_bundle),
        upload_max_bytes=int(os.environ.get("UPLOAD_MAX_BYTES", str(50 * 1024 * 1024))),
        job_ttl_seconds=int(os.environ.get("JOB_TTL_SECONDS", "3600")),
        pdf_tool_name="MalTriage",
        pdf_tool_version="v1.0.0",
        model_mitre_mapper=os.environ.get("LLM_MODEL_MITRE_MAPPER", default_model),
        model_report_generator=os.environ.get("LLM_MODEL_REPORT_GENERATOR", default_model),
        model_ioc_extractor=os.environ.get("LLM_MODEL_IOC_EXTRACTOR", default_model),
        model_threat_classifier=os.environ.get("LLM_MODEL_THREAT_CLASSIFIER", default_model),
        model_string_enricher=os.environ.get("LLM_MODEL_STRING_ENRICHER", default_model),
        model_sandbox_analyzer=os.environ.get("LLM_MODEL_SANDBOX_ANALYZER", default_model),
        llm_preset=os.environ.get("LLM_PRESET", "@local:mal-triage"),
    )
