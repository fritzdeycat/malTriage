from __future__ import annotations
import hashlib
import logging
import math
import re
from datetime import datetime, timezone

import magic
import ppdeep
import pefile
import capstone

from ..models.static_result import (
    DisasmLine, ImportEntry, ResourceInfo,
    SectionInfo, StaticAnalysisResult, YaraMatch,
)
from .. import yara_engine

logger = logging.getLogger(__name__)

_STRINGS_RE = re.compile(rb"[ -~]{4,}")
_PE_SECTION_NAMES = {".text", ".data", ".rdata", ".rsrc", ".reloc",
                     ".bss", ".edata", ".idata", ".pdata", ".tls"}
_ELF_MAGIC = bytes([0x7F, 0x45, 0x4C, 0x46])


class StaticAnalysisAgent:
    def analyze(self, file_bytes: bytes, file_name: str) -> StaticAnalysisResult:
        timestamp = datetime.now(timezone.utc).isoformat()
        md5, sha1, sha256 = self._compute_hashes(file_bytes)
        fuzzy = self._compute_fuzzy(file_bytes)
        file_type, mime_type = self._detect_file_type(file_bytes)
        entropy_overall = self._compute_entropy(file_bytes)
        sections, imports, exports, resources, version_info, is_pe = self._extract_pe_data(file_bytes)
        is_elf = self._detect_elf(file_bytes)
        yara_matches = self._run_yara(file_bytes)
        strings = self._extract_strings(file_bytes)
        disasm: list[DisasmLine] = self._disassemble_entry(file_bytes) if is_pe else []
        return StaticAnalysisResult(
            file_name=file_name, file_size=len(file_bytes),
            md5=md5, sha1=sha1, sha256=sha256, fuzzy_hash=fuzzy,
            file_type=file_type, mime_type=mime_type,
            entropy_overall=entropy_overall,
            sections=tuple(sections), imports=tuple(imports),
            exports=tuple(exports), resources=tuple(resources),
            version_info=version_info, yara_matches=tuple(yara_matches),
            strings=tuple(strings), disassembly_snippet=tuple(disasm),
            is_pe=is_pe, is_elf=is_elf, analysis_timestamp=timestamp,
        )

    def _compute_hashes(self, data: bytes) -> tuple[str, str, str]:
        return (
            hashlib.md5(data).hexdigest(),
            hashlib.sha1(data).hexdigest(),
            hashlib.sha256(data).hexdigest(),
        )

    def _compute_fuzzy(self, data: bytes) -> str:
        try:
            return ppdeep.hash(data)
        except Exception:
            return ""

    def _detect_file_type(self, data: bytes) -> tuple[str, str]:
        try:
            return (
                magic.Magic(mime=False).from_buffer(data),
                magic.Magic(mime=True).from_buffer(data),
            )
        except Exception as exc:
            logger.warning("magic detection failed: %s", exc)
            return "Unknown", "application/octet-stream"

    def _compute_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in freq if c > 0)

    def _detect_elf(self, data: bytes) -> bool:
        return data[:4] == _ELF_MAGIC

    def _extract_pe_data(
        self, data: bytes
    ) -> tuple[list, list, list, list, dict | None, bool]:
        try:
            pe = pefile.PE(data=data, fast_load=False)
        except pefile.PEFormatError:
            return [], [], [], [], None, False

        sections = [
            SectionInfo(
                name=s.Name.decode("utf-8", errors="replace").rstrip(chr(0)),
                virtual_size=s.Misc_VirtualSize,
                raw_size=s.SizeOfRawData,
                entropy=self._compute_entropy(s.get_data()),
                characteristics=s.Characteristics,
            )
            for s in pe.sections
        ]

        imports: list[ImportEntry] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("utf-8", errors="replace")
                funcs = [
                    imp.name.decode("utf-8", errors="replace") if imp.name
                    else f"ord_{imp.ordinal}"
                    for imp in entry.imports
                ]
                imports.append(ImportEntry(dll_name=dll, function_names=tuple(funcs)))

        exports: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            exports = [
                exp.name.decode("utf-8", errors="replace")
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols
                if exp.name
            ]

        resources: list[ResourceInfo] = []
        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                type_name = (
                    str(res_type.name) if (hasattr(res_type, "name") and res_type.name)
                    else pefile.RESOURCE_TYPE.get(res_type.id, str(res_type.id))
                )
                for res_id in res_type.directory.entries:
                    for res_lang in res_id.directory.entries:
                        resources.append(ResourceInfo(
                            type_name=type_name,
                            lang=res_lang.id,
                            size=res_lang.data.struct.Size,
                        ))

        version_info: dict[str, str] | None = None
        if hasattr(pe, "FileInfo"):
            vi: dict[str, str] = {}
            for fi in pe.FileInfo:
                items = fi if isinstance(fi, list) else [fi]
                for f in items:
                    if hasattr(f, "StringTable"):
                        for st in f.StringTable:
                            for k, v in st.entries.items():
                                vi[k.decode("utf-8", errors="replace")] = v.decode("utf-8", errors="replace")
            if vi:
                version_info = vi

        pe.close()
        return sections, imports, exports, resources, version_info, True

    def _run_yara(self, data: bytes) -> list[YaraMatch]:
        try:
            return [
                YaraMatch(
                    rule_name=m["rule_name"], rule_file=m["rule_file"],
                    tags=tuple(m["tags"]), meta=tuple(m["meta"].items()),
                )
                for m in yara_engine.match_file(data)
            ]
        except Exception as exc:
            logger.warning("YARA matching failed: %s", exc)
            return []

    def _extract_strings(self, data: bytes, min_len: int = 4) -> list[str]:
        found = [s.decode("ascii", errors="replace") for s in _STRINGS_RE.findall(data)]
        filtered = [
            s for s in found
            if s.lower().strip() not in _PE_SECTION_NAMES and len(s) >= min_len
        ]
        filtered.sort(key=len, reverse=True)
        return filtered[:500]

    def _disassemble_entry(self, data: bytes) -> list[DisasmLine]:
        try:
            pe = pefile.PE(data=data, fast_load=True)
            entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            entry_offset = pe.get_offset_from_rva(entry_rva)
            image_base = pe.OPTIONAL_HEADER.ImageBase
            machine = pe.FILE_HEADER.Machine
            pe.close()
            mode = capstone.CS_MODE_32 if machine == 0x14C else capstone.CS_MODE_64
            md = capstone.Cs(capstone.CS_ARCH_X86, mode)
            code = data[entry_offset: entry_offset + 200]
            lines: list[DisasmLine] = []
            for insn in md.disasm(code, image_base + entry_rva):
                lines.append(DisasmLine(insn.address, insn.mnemonic, insn.op_str))
                if len(lines) >= 30:
                    break
            return lines
        except Exception as exc:
            logger.warning("Disassembly failed: %s", exc)
            return []
