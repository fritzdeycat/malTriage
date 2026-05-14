from __future__ import annotations
import logging

from .agents.static_analysis import StaticAnalysisAgent
from .agents.mitre_mapper import MitreMapperAgent
from .agents.report_generator import ReportGeneratorAgent
from .agents.ioc_extractor import IocExtractorAgent
from .agents.threat_classifier import ThreatClassifierAgent
from .agents.string_enricher import StringEnricherAgent
from .agents.sandbox_analyzer import SandboxAnalyzerAgent
from .config import Config
from .llm_client import create_client

logger = logging.getLogger(__name__)


class PipelineError(Exception):
    def __init__(self, stage: str, cause: Exception) -> None:
        super().__init__(f"Pipeline failed at stage '{stage}': {cause}")
        self.stage = stage
        self.cause = cause


def run_pipeline(file_bytes: bytes, file_name: str, config: Config) -> tuple[bytes, dict]:
    try:
        logger.info("Stage: static_analysis — %s", file_name)
        static_result = StaticAnalysisAgent().analyze(file_bytes, file_name)
    except Exception as exc:
        raise PipelineError("static_analysis", exc) from exc

    client = create_client(config)

    try:
        logger.info("Stage: mitre_mapper")
        mitre_mapping = MitreMapperAgent(client, config).map(static_result)
    except Exception as exc:
        raise PipelineError("mitre_mapper", exc) from exc

    try:
        logger.info("Stage: ioc_extractor")
        ioc_report = IocExtractorAgent(client, config).extract(static_result)
    except Exception as exc:
        raise PipelineError("ioc_extractor", exc) from exc

    try:
        logger.info("Stage: threat_classifier")
        classification = ThreatClassifierAgent(client, config).classify(static_result, mitre_mapping)
    except Exception as exc:
        raise PipelineError("threat_classifier", exc) from exc

    try:
        logger.info("Stage: string_enricher")
        string_enrichment = StringEnricherAgent(client, config).enrich(static_result)
    except Exception as exc:
        raise PipelineError("string_enricher", exc) from exc

    try:
        logger.info("Stage: sandbox_analyzer")
        sandbox_prediction = SandboxAnalyzerAgent(client, config).predict(static_result, mitre_mapping)
    except Exception as exc:
        raise PipelineError("sandbox_analyzer", exc) from exc

    try:
        logger.info("Stage: report_generator")
        pdf_bytes = ReportGeneratorAgent(client, config).generate(static_result, mitre_mapping)
    except Exception as exc:
        raise PipelineError("report_generator", exc) from exc

    metadata = {
        "sha256": static_result.sha256,
        "md5": static_result.md5,
        "file_name": static_result.file_name,
        "file_size": static_result.file_size,
        "file_type": static_result.file_type,
        "technique_count": len(mitre_mapping.techniques),
        "tactics": list(mitre_mapping.tactics_summary),
        "yara_match_count": len(static_result.yara_matches),
        "analysis_timestamp": static_result.analysis_timestamp,
        "entropy": round(static_result.entropy_overall, 4),
        # enrichment results
        "ioc_count": sum([
            len(ioc_report.ips), len(ioc_report.domains),
            len(ioc_report.urls), len(ioc_report.registry_keys),
        ]),
        "threat_severity": classification.severity,
        "threat_category": classification.category,
        "threat_family": classification.family,
        "classification_confidence": round(classification.confidence, 3),
        "suspicious_string_count": len(string_enrichment.suspicious),
        "sandbox_confidence": round(sandbox_prediction.confidence, 3),
        "predicted_behaviors": sandbox_prediction.behaviors,
    }
    return pdf_bytes, metadata
