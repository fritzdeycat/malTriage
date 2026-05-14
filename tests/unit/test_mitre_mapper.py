import pytest
from unittest.mock import MagicMock, patch

from backend.models.mitre_mapping import MitreMapping, TechniqueHit
from backend.models.static_result import StaticAnalysisResult


def make_static_result() -> StaticAnalysisResult:
    from datetime import datetime, timezone
    return StaticAnalysisResult(
        file_name="sample.exe", file_size=1024,
        md5="a" * 32, sha1="b" * 40, sha256="c" * 64,
        fuzzy_hash="", file_type="PE32 executable", mime_type="application/x-dosexec",
        entropy_overall=6.5, sections=(), imports=(), exports=(), resources=(),
        version_info=None, yara_matches=(), strings=(), disassembly_snippet=(),
        is_pe=True, is_elf=False,
        analysis_timestamp=datetime.now(timezone.utc).isoformat(),
    )


@pytest.fixture
def llm_json_response():
    return '[{"technique_id": "T1055", "confidence": 0.85, "rationale": "Imports CreateRemoteThread"}]'


def test_mapper_returns_mitre_mapping(mocker, llm_json_response):
    from backend.agents.mitre_mapper import MitreMapperAgent
    from backend.config import Config

    client = MagicMock()
    client.chat.completions.create.return_value = MagicMock(
        choices=[MagicMock(message=MagicMock(content=llm_json_response))]
    )
    config = MagicMock(spec=Config)
    config.llm_model = "test-model"

    mocker.patch("backend.attack_bundle.get_all_technique_ids", return_value=["T1055", "T1059"])
    mocker.patch("backend.attack_bundle.get_tactics_for_technique", return_value=["Defense Evasion"])
    mocker.patch("backend.attack_bundle.get_technique_name", return_value="Process Injection")
    mocker.patch("backend.attack_bundle.get_technique_url", return_value="https://attack.mitre.org/techniques/T1055")

    agent = MitreMapperAgent(client, config)
    result = agent.map(make_static_result())

    assert isinstance(result, MitreMapping)
    assert len(result.techniques) == 1
    hit = result.techniques[0]
    assert hit.technique_id == "T1055"
    assert hit.confidence == 0.85
    assert hit.tactic == "Defense Evasion"


def test_mapper_filters_invalid_technique_ids(mocker):
    from backend.agents.mitre_mapper import MitreMapperAgent
    from backend.config import Config

    bad_json = '[{"technique_id": "T9999", "confidence": 0.9, "rationale": "fake"}]'
    client = MagicMock()
    client.chat.completions.create.return_value = MagicMock(
        choices=[MagicMock(message=MagicMock(content=bad_json))]
    )
    config = MagicMock(spec=Config)
    config.llm_model = "test-model"

    mocker.patch("backend.attack_bundle.get_all_technique_ids", return_value=["T1055"])

    agent = MitreMapperAgent(client, config)
    result = agent.map(make_static_result())

    assert result.techniques == ()


def test_mapper_handles_invalid_json(mocker):
    from backend.agents.mitre_mapper import MitreMapperAgent
    from backend.config import Config

    client = MagicMock()
    client.chat.completions.create.return_value = MagicMock(
        choices=[MagicMock(message=MagicMock(content="not json at all"))]
    )
    config = MagicMock(spec=Config)
    config.llm_model = "test-model"

    mocker.patch("backend.attack_bundle.get_all_technique_ids", return_value=["T1055"])

    agent = MitreMapperAgent(client, config)
    result = agent.map(make_static_result())

    assert result.techniques == ()


def test_mapper_handles_markdown_fenced_json(mocker):
    from backend.agents.mitre_mapper import MitreMapperAgent
    from backend.config import Config

    fenced = '```json\n[{"technique_id": "T1059", "confidence": 0.7, "rationale": "cmd.exe usage"}]\n```'
    client = MagicMock()
    client.chat.completions.create.return_value = MagicMock(
        choices=[MagicMock(message=MagicMock(content=fenced))]
    )
    config = MagicMock(spec=Config)
    config.llm_model = "test-model"

    mocker.patch("backend.attack_bundle.get_all_technique_ids", return_value=["T1059"])
    mocker.patch("backend.attack_bundle.get_tactics_for_technique", return_value=["Execution"])
    mocker.patch("backend.attack_bundle.get_technique_name", return_value="Command and Scripting Interpreter")
    mocker.patch("backend.attack_bundle.get_technique_url", return_value="https://attack.mitre.org/techniques/T1059")

    agent = MitreMapperAgent(client, config)
    result = agent.map(make_static_result())

    assert len(result.techniques) == 1
    assert result.techniques[0].technique_id == "T1059"
