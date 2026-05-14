from __future__ import annotations
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class SectionInfo:
    name: str
    virtual_size: int
    raw_size: int
    entropy: float
    characteristics: int


@dataclass(frozen=True)
class ImportEntry:
    dll_name: str
    function_names: tuple[str, ...]


@dataclass(frozen=True)
class ResourceInfo:
    type_name: str
    lang: int
    size: int


@dataclass(frozen=True)
class YaraMatch:
    rule_name: str
    rule_file: str
    tags: tuple[str, ...]
    meta: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class DisasmLine:
    address: int
    mnemonic: str
    op_str: str


@dataclass(frozen=True)
class StaticAnalysisResult:
    file_name: str
    file_size: int
    md5: str
    sha1: str
    sha256: str
    fuzzy_hash: str
    file_type: str
    mime_type: str
    entropy_overall: float
    sections: tuple[SectionInfo, ...]
    imports: tuple[ImportEntry, ...]
    exports: tuple[str, ...]
    resources: tuple[ResourceInfo, ...]
    version_info: Optional[dict[str, str]]
    yara_matches: tuple[YaraMatch, ...]
    strings: tuple[str, ...]
    disassembly_snippet: tuple[DisasmLine, ...]
    is_pe: bool
    is_elf: bool
    analysis_timestamp: str
