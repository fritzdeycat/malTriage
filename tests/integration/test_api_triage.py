import pytest
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone

from backend.app import create_app
from backend.config import Config
from backend.models.static_result import StaticAnalysisResult
from backend.models.mitre_mapping import MitreMapping


@pytest.fixture
def test_config():
    return Config(
        llm_provider="lmstudio",
        llm_base_url="http://localhost:1234/v1",
        llm_model="test-model",
        llm_api_key="lm-studio",
        anthropic_api_key=None,
        yara_rules_dir="backend/yara_rules",
        attack_bundle_path="backend/attack_data/enterprise-attack.json",
        upload_max_bytes=10 * 1024 * 1024,
        job_ttl_seconds=60,
        pdf_tool_name="MalTriage",
        pdf_tool_version="v1.0.0",
    )


@pytest.fixture
def app(test_config, mocker):
    mocker.patch("backend.yara_engine.get_rules")
    mocker.patch("backend.attack_bundle.get_attack_src")
    app = create_app(test_config)
    app.config["TESTING"] = True
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def make_fake_static():
    return StaticAnalysisResult(
        file_name="sample.exe", file_size=512,
        md5="a" * 32, sha1="b" * 40, sha256="d" * 64,
        fuzzy_hash="", file_type="PE32", mime_type="application/x-dosexec",
        entropy_overall=6.0, sections=(), imports=(), exports=(), resources=(),
        version_info=None, yara_matches=(), strings=(), disassembly_snippet=(),
        is_pe=True, is_elf=False,
        analysis_timestamp=datetime.now(timezone.utc).isoformat(),
    )


def make_fake_mapping():
    return MitreMapping(
        techniques=(), tactics_summary=(), llm_model="test",
        mapping_timestamp=datetime.now(timezone.utc).isoformat(),
    )


def test_submit_triage_returns_job_id(client, mocker):
    mocker.patch("backend.pipeline.run_pipeline",
                 return_value=(b"%PDF-test", {"sha256": "d" * 64, "file_name": "sample.exe",
                 "file_size": 512, "file_type": "PE32", "technique_count": 0,
                 "tactics": [], "yara_match_count": 0,
                 "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
                 "md5": "a" * 32, "entropy": 6.0}))
    data = {"file": (b"MZfake PE content", "sample.exe")}
    res = client.post("/api/triage/", data=data, content_type="multipart/form-data")
    assert res.status_code == 202
    json_data = res.get_json()
    assert "job_id" in json_data
    assert json_data["status"] == "PENDING"


def test_submit_triage_no_file(client):
    res = client.post("/api/triage/", data={}, content_type="multipart/form-data")
    assert res.status_code == 400


def test_get_job_status_not_found(client):
    res = client.get("/api/triage/nonexistent-job-id")
    assert res.status_code == 404


def test_download_report_not_found(client):
    res = client.get("/api/triage/nonexistent-job-id/report")
    assert res.status_code == 404
