import pytest
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone

from backend.pipeline import run_pipeline, PipelineError
from backend.models.static_result import StaticAnalysisResult
from backend.models.mitre_mapping import MitreMapping


def make_fake_static():
    return StaticAnalysisResult(
        file_name="test.exe", file_size=100,
        md5="a" * 32, sha1="b" * 40, sha256="c" * 64,
        fuzzy_hash="", file_type="PE32", mime_type="application/x-dosexec",
        entropy_overall=5.0, sections=(), imports=(), exports=(), resources=(),
        version_info=None, yara_matches=(), strings=(), disassembly_snippet=(),
        is_pe=True, is_elf=False,
        analysis_timestamp=datetime.now(timezone.utc).isoformat(),
    )


def make_fake_mapping():
    return MitreMapping(
        techniques=(), tactics_summary=(), llm_model="test",
        mapping_timestamp=datetime.now(timezone.utc).isoformat(),
    )


def test_run_pipeline_success(mocker):
    mocker.patch("backend.pipeline.StaticAnalysisAgent.analyze", return_value=make_fake_static())
    mocker.patch("backend.pipeline.MitreMapperAgent.map", return_value=make_fake_mapping())
    mocker.patch("backend.pipeline.ReportGeneratorAgent.generate", return_value=b"%PDF-test")
    mocker.patch("backend.pipeline.create_client", return_value=MagicMock())

    config = MagicMock()
    pdf, metadata = run_pipeline(b"fake bytes", "test.exe", config)

    assert pdf == b"%PDF-test"
    assert metadata["file_name"] == "test.exe"
    assert "sha256" in metadata


def test_run_pipeline_raises_on_static_failure(mocker):
    mocker.patch("backend.pipeline.StaticAnalysisAgent.analyze",
                 side_effect=RuntimeError("parse error"))
    config = MagicMock()

    with pytest.raises(PipelineError) as exc_info:
        run_pipeline(b"bad", "bad.exe", config)

    assert exc_info.value.stage == "static_analysis"
