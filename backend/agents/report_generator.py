from __future__ import annotations
import logging

from fpdf import FPDF
from openai import OpenAI

from ..models.static_result import StaticAnalysisResult
from ..models.mitre_mapping import MitreMapping
from ..config import Config
from ..llm_client import chat_complete

logger = logging.getLogger(__name__)

# Page geometry constants (A4, mm)
PAGE_W   = 210
L_MARGIN = 10
R_MARGIN = 10
T_MARGIN = 10
USABLE_W = PAGE_W - L_MARGIN - R_MARGIN  # 190 mm
LABEL_W  = 45
VALUE_W  = USABLE_W - LABEL_W            # 145 mm

# Safe char budgets at Helvetica 9pt (~2 mm/char)
_VALUE_MAX_CHARS = 72   # fits VALUE_W in one line
_CELL_MAX_CHARS  = 95   # fits USABLE_W in one line

_NARRATIVE_SYSTEM = (
    "You are a senior malware analyst writing a professional triage report. "
    "Write clearly and concisely. Structure your response exactly as shown.\n\n"
    "CRITICAL RULES - you MUST follow these:\n"
    "- Use ONLY plain ASCII characters (codes 32-126).\n"
    "- Do NOT use em dashes (use a hyphen -), en dashes (use -), "
    "smart quotes (use straight \" or '), ellipsis (use ...), bullet points (use *), "
    "or ANY character with a code above 126.\n"
    "- Do not use markdown, bold, italic, or any special formatting.\n"
    "- Only state what the evidence supports. Do not fabricate IOCs or technique IDs.\n\n"
    "OUTPUT FORMAT (copy this structure exactly):\n"
    "EXECUTIVE SUMMARY:\n"
    "[2-3 plain ASCII sentences for non-technical stakeholders]\n\n"
    "TECHNICAL ANALYSIS:\n"
    "[3-5 plain ASCII paragraphs of detailed technical findings]"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _s(value: object, max_chars: int = _VALUE_MAX_CHARS) -> str:
    """Sanitize and truncate any value for safe PDF rendering with Helvetica."""
    if value is None:
        return "N/A"
    text = str(value)
    replacements = {
        "\u2014": "-",   "\u2013": "-",
        "\u2018": "'",   "\u2019": "'",
        "\u201c": '"',   "\u201d": '"',
        "\u2026": "...", "\u2022": "*",
        "\u00b7": "*",   "\u200b": "",
        "\u00e2": "",    "\u20ac": "EUR",
        "\u00a0": " ",   "\u2010": "-",
        "\u2011": "-",   "\u2012": "-",
    }
    for ch, rep in replacements.items():
        text = text.replace(ch, rep)
    # Drop anything that cannot be encoded as latin-1
    text = text.encode("latin-1", errors="replace").decode("latin-1")
    if len(text) > max_chars:
        text = text[: max_chars - 3] + "..."
    return text


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------

class ReportGeneratorAgent:
    def __init__(self, client: OpenAI, config: Config) -> None:
        self._client = client
        self._config = config

    def generate(self, result: StaticAnalysisResult, mapping: MitreMapping) -> bytes:
        exec_summary, tech_narrative = self._generate_narrative(result, mapping)
        return self._render_pdf(result, mapping, exec_summary, tech_narrative)

    # ------------------------------------------------------------------ LLM

    def _generate_narrative(
        self, result: StaticAnalysisResult, mapping: MitreMapping
    ) -> tuple[str, str]:
        prompt = self._build_prompt(result, mapping)
        raw = chat_complete(
            self._client, self._config.model_report_generator,
            _NARRATIVE_SYSTEM, prompt, temperature=0.15,
            preset=self._config.llm_preset,
        )
        exec_s, tech_n = self._parse_narrative(raw)
        return _s(exec_s, 2000), _s(tech_n, 4000)

    def _build_prompt(self, result: StaticAnalysisResult, mapping: MitreMapping) -> str:
        techniques = ", ".join(
            f"{t.technique_id} {t.technique_name}" for t in mapping.techniques[:6]
        )
        yara_hits = ", ".join(m.rule_name for m in result.yara_matches) or "None"
        imports_str = ", ".join(imp.dll_name for imp in result.imports[:6])
        return (
            f"File: {result.file_name} | SHA256: {result.sha256[:16]}...\n"
            f"Type: {result.file_type} | Size: {result.file_size} bytes\n"
            f"Entropy: {result.entropy_overall:.2f}/8.0\n"
            f"YARA hits: {yara_hits}\n"
            f"Top ATT&CK techniques: {techniques}\n"
            f"Tactics: {', '.join(mapping.tactics_summary)}\n"
            f"Imports: {imports_str}\n"
            f"Remember: use ONLY plain ASCII characters in your response."
        )

    @staticmethod
    def _parse_narrative(raw: str) -> tuple[str, str]:
        if "EXECUTIVE SUMMARY:" in raw and "TECHNICAL ANALYSIS:" in raw:
            parts = raw.split("TECHNICAL ANALYSIS:", 1)
            return (
                parts[0].replace("EXECUTIVE SUMMARY:", "").strip(),
                parts[1].strip(),
            )
        paragraphs = [p.strip() for p in raw.strip().split("\n\n") if p.strip()]
        if len(paragraphs) >= 2:
            return paragraphs[0], "\n\n".join(paragraphs[1:])
        fallback = raw.strip() or "No narrative generated."
        return fallback[:400], fallback

    # ------------------------------------------------------------------ PDF

    def _render_pdf(
        self,
        result: StaticAnalysisResult,
        mapping: MitreMapping,
        exec_summary: str,
        tech_narrative: str,
    ) -> bytes:
        pdf = FPDF()
        pdf.set_margins(L_MARGIN, T_MARGIN, R_MARGIN)
        pdf.set_auto_page_break(auto=True, margin=18)
        pdf.add_page()
        self._header(pdf, result)
        self._executive_summary(pdf, exec_summary)
        self._static_section(pdf, result)
        self._attack_table(pdf, mapping)
        self._narrative_section(pdf, tech_narrative)
        self._footer(pdf, result)
        return bytes(pdf.output())

    # -- header ---------------------------------------------------------------

    def _header(self, pdf: FPDF, result: StaticAnalysisResult) -> None:
        pdf.set_font("Helvetica", "B", 20)
        pdf.set_text_color(30, 30, 30)
        pdf.cell(USABLE_W, 12, _s(self._config.pdf_tool_name, 50),
                 new_x="LMARGIN", new_y="NEXT", align="C")

        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(USABLE_W, 6,
                 f"Malware Triage Report  |  {_s(self._config.pdf_tool_version, 20)}",
                 new_x="LMARGIN", new_y="NEXT", align="C")
        pdf.cell(USABLE_W, 6, f"Timestamp: {_s(result.analysis_timestamp, 40)}",
                 new_x="LMARGIN", new_y="NEXT", align="C")
        # SHA256 is 64 hex chars — fits one line at 8pt
        pdf.set_font("Helvetica", "", 8)
        pdf.cell(USABLE_W, 5, f"SHA256: {result.sha256}",
                 new_x="LMARGIN", new_y="NEXT", align="C")
        pdf.ln(4)

        pdf.set_draw_color(200, 0, 0)
        pdf.set_line_width(0.5)
        pdf.line(L_MARGIN, pdf.get_y(), PAGE_W - R_MARGIN, pdf.get_y())
        pdf.ln(5)

    # -- executive summary ----------------------------------------------------

    def _executive_summary(self, pdf: FPDF, summary: str) -> None:
        self._section_title(pdf, "Executive Summary")
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(60, 60, 60)
        pdf.multi_cell(USABLE_W, 6, summary, new_x="LMARGIN", new_y="NEXT")
        pdf.ln(4)

    # -- static analysis ------------------------------------------------------

    def _static_section(self, pdf: FPDF, result: StaticAnalysisResult) -> None:
        self._section_title(pdf, "Static Analysis Findings")
        pdf.set_fill_color(240, 240, 240)

        rows = [
            ("File Name",  _s(result.file_name)),
            ("File Size",  f"{result.file_size:,} bytes"),
            ("File Type",  _s(result.file_type)),
            ("MD5",        result.md5),
            ("SHA1",       result.sha1),
            ("SHA256",     result.sha256),
            ("Fuzzy Hash", _s(result.fuzzy_hash)),
            ("Entropy",    f"{result.entropy_overall:.4f}"),
        ]
        for label, value in rows:
            pdf.set_x(L_MARGIN)
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(LABEL_W, 6, label, border=1, fill=True)
            pdf.set_font("Helvetica", "", 9)
            # cell() not multi_cell() — prevents wrapped lines bleeding left over label
            pdf.cell(VALUE_W, 6, value, border=1, new_x="LMARGIN", new_y="NEXT")
        pdf.ln(3)

        if result.yara_matches:
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(30, 30, 30)
            pdf.cell(USABLE_W, 7, "YARA Matches", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(60, 60, 60)
            for m in result.yara_matches:
                tags = f" [{', '.join(_s(t, 20) for t in m.tags)}]" if m.tags else ""
                line = f"  * {_s(m.rule_name, 35)}{tags}  ({_s(m.rule_file, 25)})"
                pdf.cell(USABLE_W, 5, _s(line, _CELL_MAX_CHARS),
                         new_x="LMARGIN", new_y="NEXT")
            pdf.ln(2)

        if result.sections:
            pdf.set_font("Helvetica", "B", 11)
            pdf.set_text_color(30, 30, 30)
            pdf.cell(USABLE_W, 7, "PE Sections", new_x="LMARGIN", new_y="NEXT")
            col_w  = [40, 35, 35, 30, 30]  # total = 170 < USABLE_W
            headers = ["Name", "Virt Size", "Raw Size", "Entropy", "Flag"]
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_fill_color(200, 200, 200)
            pdf.set_x(L_MARGIN)
            for h, w in zip(headers, col_w):
                pdf.cell(w, 6, h, border=1, fill=True)
            pdf.ln()
            pdf.set_font("Helvetica", "", 9)
            for s in result.sections:
                flag = "HIGH" if s.entropy > 7.0 else ("MED" if s.entropy > 6.0 else "")
                pdf.set_x(L_MARGIN)
                pdf.cell(40, 6, _s(s.name, 20),    border=1)
                pdf.cell(35, 6, str(s.virtual_size), border=1)
                pdf.cell(35, 6, str(s.raw_size),    border=1)
                pdf.cell(30, 6, f"{s.entropy:.4f}", border=1)
                pdf.cell(30, 6, flag,               border=1)
                pdf.ln()
            pdf.ln(3)

    # -- ATT&CK table ---------------------------------------------------------

    def _attack_table(self, pdf: FPDF, mapping: MitreMapping) -> None:
        if not mapping.techniques:
            return
        self._section_title(pdf, "MITRE ATT&CK Mappings")
        col_w   = [38, 28, 94, 30]   # total = 190 = USABLE_W
        headers = ["Tactic", "ID", "Technique Name", "Confidence"]
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_fill_color(200, 200, 200)
        pdf.set_x(L_MARGIN)
        for h, w in zip(headers, col_w):
            pdf.cell(w, 6, h, border=1, fill=True)
        pdf.ln()
        pdf.set_font("Helvetica", "", 9)
        for t in mapping.techniques:
            try:
                conf_pct = f"{float(t.confidence) * 100:.0f}%"
            except (TypeError, ValueError):
                conf_pct = _s(str(t.confidence), 8)
            pdf.set_x(L_MARGIN)
            pdf.cell(38, 6, _s(t.tactic, 22),         border=1)
            pdf.cell(28, 6, _s(t.technique_id, 15),   border=1)
            pdf.cell(94, 6, _s(t.technique_name, 52), border=1)
            pdf.cell(30, 6, conf_pct,                  border=1)
            pdf.ln()
        pdf.ln(5)

    # -- narrative ------------------------------------------------------------

    def _narrative_section(self, pdf: FPDF, narrative: str) -> None:
        if not narrative:
            return
        self._section_title(pdf, "Technical Analysis")
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(60, 60, 60)
        pdf.multi_cell(USABLE_W, 6, narrative, new_x="LMARGIN", new_y="NEXT")

    # -- footer ---------------------------------------------------------------

    def _footer(self, pdf: FPDF, result: StaticAnalysisResult) -> None:
        pdf.ln(5)
        pdf.set_draw_color(200, 0, 0)
        pdf.line(L_MARGIN, pdf.get_y(), PAGE_W - R_MARGIN, pdf.get_y())
        pdf.ln(3)
        pdf.set_font("Helvetica", "I", 8)
        pdf.set_text_color(150, 150, 150)
        footer = (
            f"{_s(self._config.pdf_tool_version, 20)}  |  "
            f"SHA256: {result.sha256}  |  "
            f"{_s(result.analysis_timestamp, 40)}"
        )
        pdf.cell(USABLE_W, 5, footer, new_x="LMARGIN", new_y="NEXT", align="C")

    # -- helpers --------------------------------------------------------------

    @staticmethod
    def _section_title(pdf: FPDF, title: str) -> None:
        pdf.set_font("Helvetica", "B", 13)
        pdf.set_text_color(30, 30, 30)
        pdf.cell(USABLE_W, 8, title, new_x="LMARGIN", new_y="NEXT")
