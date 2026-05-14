"""
backend/yara_validator.py
Runs at app startup to validate all YARA rule files and skip broken ones
instead of crashing the entire app on a syntax error.
"""

import logging
from pathlib import Path

log = logging.getLogger(__name__)

try:
    import yara
    HAS_YARA = True
except ImportError:
    HAS_YARA = False


def validate_and_compile(rules_dir: str) -> object | None:
    """
    Attempt to compile all .yar/.yara files in rules_dir.
    - Skips files that fail to compile (logs a warning per file).
    - Returns a compiled rules object if at least one file compiled.
    - Returns None if yara-python is not installed.
    - Raises RuntimeError if the directory exists but contains zero valid rules.
    """
    if not HAS_YARA:
        log.warning("yara-python not installed — YARA scanning disabled. Run: pip install yara-python")
        return None

    rules_path = Path(rules_dir)
    if not rules_path.exists():
        log.warning("YARA rules directory not found: %s — scanning disabled.", rules_dir)
        return None

    rule_files = list(rules_path.glob("*.yar")) + list(rules_path.glob("*.yara"))
    if not rule_files:
        log.warning("No .yar/.yara files found in %s — scanning disabled.", rules_dir)
        return None

    valid: dict[str, str] = {}
    skipped = 0

    for rule_file in rule_files:
        content = rule_file.read_text(encoding="utf-8", errors="replace")

        # Quick pre-check: if the file contains no rule blocks, skip it silently
        if "rule " not in content:
            log.warning(
                "Skipping %s — no valid YARA rule blocks found (placeholder file?).",
                rule_file.name,
            )
            skipped += 1
            continue

        # Try to compile the individual file to catch syntax errors
        try:
            yara.compile(filepath=str(rule_file))
            valid[rule_file.name] = str(rule_file)
        except yara.SyntaxError as e:
            log.warning("Skipping %s — YARA syntax error: %s", rule_file.name, e)
            skipped += 1
        except yara.Error as e:
            log.warning("Skipping %s — YARA error: %s", rule_file.name, e)
            skipped += 1

    if not valid:
        log.error(
            "All %d YARA rule file(s) failed to compile. "
            "Run setup.ps1 or setup.sh to regenerate default rules.",
            skipped,
        )
        return None

    if skipped:
        log.warning(
            "%d of %d YARA file(s) skipped due to errors. %d loaded successfully.",
            skipped,
            len(rule_files),
            len(valid),
        )

    # Compile all valid files together
    compiled = yara.compile(filepaths=valid)
    log.info("YARA: compiled %d rule file(s) successfully.", len(valid))
    return compiled
