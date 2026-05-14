from __future__ import annotations
import logging
from pathlib import Path
from typing import Optional
import yara

logger = logging.getLogger(__name__)

_compiled_rules: Optional[yara.Rules] = None


def compile_rules(rules_dir: str) -> yara.Rules:
    rule_files = list(Path(rules_dir).glob("*.yar"))
    if not rule_files:
        raise RuntimeError(f"No .yar files found in {rules_dir}")

    valid: dict[str, str] = {}
    skipped = 0

    for rule_file in rule_files:
        content = rule_file.read_text(encoding="utf-8", errors="replace")
        if "rule " not in content:
            logger.warning("Skipping %s — no valid rule blocks (placeholder?)", rule_file.name)
            skipped += 1
            continue
        try:
            yara.compile(filepath=str(rule_file))
            valid[rule_file.stem] = str(rule_file)
        except yara.SyntaxError as e:
            logger.warning("Skipping %s — syntax error: %s", rule_file.name, e)
            skipped += 1
        except yara.Error as e:
            logger.warning("Skipping %s — YARA error: %s", rule_file.name, e)
            skipped += 1

    if not valid:
        raise RuntimeError(
            f"All {skipped} YARA file(s) in {rules_dir} failed to compile. "
            "Run setup.ps1 to regenerate default rules."
        )

    if skipped:
        logger.warning("%d file(s) skipped, %d loaded successfully", skipped, len(valid))

    rules = yara.compile(filepaths=valid)
    logger.info("Compiled %d YARA rule files from %s", len(valid), rules_dir)
    return rules


def get_rules(rules_dir: str | None = None) -> yara.Rules:
    global _compiled_rules
    if _compiled_rules is None:
        if rules_dir is None:
            raise RuntimeError("rules_dir required on first call to get_rules()")
        _compiled_rules = compile_rules(rules_dir)
    return _compiled_rules


def match_file(data: bytes) -> list[dict]:
    rules = get_rules()
    matches = rules.match(data=data)
    return [
        {
            "rule_name": m.rule,
            "rule_file": m.namespace,
            "tags": list(m.tags),
            "meta": {k: str(v) for k, v in m.meta.items()},
        }
        for m in matches
    ]
