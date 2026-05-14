import hashlib
import pytest
from unittest.mock import patch

from backend.agents.static_analysis import StaticAnalysisAgent
from backend.models.static_result import StaticAnalysisResult


@pytest.fixture(autouse=True)
def mock_yara(mocker):
    mocker.patch("backend.yara_engine.match_file", return_value=[])


def test_compute_hashes(plain_bytes):
    agent = StaticAnalysisAgent()
    md5, sha1, sha256 = agent._compute_hashes(plain_bytes)
    assert md5 == hashlib.md5(plain_bytes).hexdigest()
    assert sha1 == hashlib.sha1(plain_bytes).hexdigest()
    assert sha256 == hashlib.sha256(plain_bytes).hexdigest()
    assert len(md5) == 32
    assert len(sha256) == 64


def test_compute_entropy_uniform():
    agent = StaticAnalysisAgent()
    data = bytes(range(256)) * 10
    entropy = agent._compute_entropy(data)
    assert abs(entropy - 8.0) < 0.01


def test_compute_entropy_zero():
    agent = StaticAnalysisAgent()
    entropy = agent._compute_entropy(b"\x00" * 1000)
    assert entropy == 0.0


def test_compute_entropy_empty():
    agent = StaticAnalysisAgent()
    assert agent._compute_entropy(b"") == 0.0


def test_extract_strings_min_length(plain_bytes):
    agent = StaticAnalysisAgent()
    strings = agent._extract_strings(plain_bytes, min_len=4)
    assert all(len(s) >= 4 for s in strings)
    assert len(strings) <= 500


def test_extract_strings_sorted_by_length(plain_bytes):
    agent = StaticAnalysisAgent()
    strings = agent._extract_strings(plain_bytes)
    if len(strings) >= 2:
        for i in range(len(strings) - 1):
            assert len(strings[i]) >= len(strings[i + 1])


def test_detect_elf():
    agent = StaticAnalysisAgent()
    elf_magic = bytes([0x7F, 0x45, 0x4C, 0x46]) + b"\x00" * 100
    assert agent._detect_elf(elf_magic) is True
    assert agent._detect_elf(b"MZ" + b"\x00" * 100) is False


def test_analyze_plain_bytes(plain_bytes):
    agent = StaticAnalysisAgent()
    result = agent.analyze(plain_bytes, "test.bin")
    assert isinstance(result, StaticAnalysisResult)
    assert result.file_name == "test.bin"
    assert result.file_size == len(plain_bytes)
    assert len(result.sha256) == 64
    assert result.is_pe is False
    assert result.is_elf is False
    assert result.entropy_overall > 0.0
    assert isinstance(result.strings, tuple)
    assert isinstance(result.analysis_timestamp, str)


def test_analyze_non_pe_has_no_imports(plain_bytes):
    agent = StaticAnalysisAgent()
    result = agent.analyze(plain_bytes, "test.bin")
    assert result.imports == ()
    assert result.sections == ()
