import pytest
from unittest.mock import MagicMock
from datetime import datetime, timezone

from backend.models.static_result import StaticAnalysisResult
from backend.models.mitre_mapping import MitreMapping, TechniqueHit


def make_static_result() -> StaticAnalysisResult:
    return StaticAnalysisResult(
        file_name="sample.exe", file_size=2048,
        md5="a" * 32, sha1="b" * 40, sha256="c" * 64,
        fuzzy_hash="3:abc", file_type="PE32 executable",
        mime_type="application/x-dosexec", entropy_overall=7.1,
        sections=(), imports=(), exports=(), resources=(),
        version_info=None, yara_matches=(), strings=(),
        disassembly_snippet=(), is_pe=True, is_elf=False,
        analysis_timestamp=datetime.now(timezone.utc).isoformat(),
    )


def make_mitre_mapping() -> MitreMapping:
    hit = TechniqueHit(
        tactic="Defense Evasion", technique_id="T1027",
        technique_name="Obfuscated Files or Information",
        confidence=0.92, rationale="High entropy section",
        url="https://attack.mitre.org/techniques/T1027",
    )
    return MitreMapping(
        techniques=(hit,),
        tactics_summary=("Defense Evasion",),
        llm_model="test-model",
        mapping_timestamp=datetime.now(timezone.utc).isoformat(),
    )


def test_generate_returns_pdf_bytes(mocker):
    from backend.agents.report_generator import ReportGeneratorAgent
    from backend.config import Config

    narrative_response = (
        "EXECUTIVE SUMMARY:\nThis file is suspicious.\n\n"
        "TECHNICAL ANALYSIS:\nHigh entropy section suggests packing."
    )
    client = MagicMock()
    client.chat.completions.create.return_value = MagicMock(
        choices=[MagicMock(message=MagicMock(content=narrative_response))]
    )
    config = MagicMock(spec=Config)
    config.llm_model = "test-model"
    config.pdf_tool_name = "MalTriage"
    config.pdf_tool_version = "v1.0.0"

    agent = ReportGeneratorAgent(client, config)
    pdf = agent.generate(make_static_result(), make_mitre_mapping())

    assert isinstance(pdf, bytes)
    assert pdf[:4] == b"%PDF"


def test_parse_narrative_with_markers():
    from backend.agents.report_generator import ReportGeneratorAgent
    agent = ReportGeneratorAgent.__new__(ReportGeneratorAgent)
    raw = "EXECUTIVE SUMMARY:\nShort summary.\n\nTECHNICAL ANALYSIS:\nDetailed findings here."
    exec_s, tech_n = agent._parse_narrative(raw)
    assert "Short summary" in exec_s
    assert "Detailed findings" in tech_n


def test_parse_narrative_no_markers():
    from backend.agents.report_generator import ReportGeneratorAgent
    agent = ReportGeneratorAgent.__new__(ReportGeneratorAgent)
    raw = "First paragraph with summary info.\n\nSecond paragraph with technical details.\n\nThird paragraph."
    exec_s, tech_n = agent._parse_narrative(raw)
    assert exec_s
    assert tech_n
    assert len(exec_s) > 0
    assert len(tech_n) > 0
