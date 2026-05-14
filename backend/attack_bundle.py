from __future__ import annotations
import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

_attack_src = None
_bundle_path: Optional[str] = None


def get_attack_src(bundle_path: str | None = None):
    global _attack_src, _bundle_path
    if _attack_src is not None:
        return _attack_src

    path = bundle_path or _bundle_path
    if path is None:
        raise RuntimeError("bundle_path required on first call to get_attack_src()")

    if not Path(path).exists():
        raise FileNotFoundError(
            f"ATT&CK bundle not found at {path}.\n"
            "Run:  python -m backend.download_attack"
        )

    from mitreattack.stix20 import MitreAttackData
    _attack_src = MitreAttackData(path)
    _bundle_path = path
    logger.info("Loaded MITRE ATT&CK bundle from %s", path)
    return _attack_src


def get_all_technique_ids() -> list[str]:
    src = get_attack_src()
    techniques = src.get_techniques(remove_revoked_deprecated=True)
    ids: list[str] = []
    for t in techniques:
        for ref in t.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                ids.append(ref["external_id"])
    return sorted(ids)


def get_technique_url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/")


def get_tactics_for_technique(technique_id: str) -> list[str]:
    src = get_attack_src()
    for t in src.get_techniques(remove_revoked_deprecated=True):
        for ref in t.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id") == technique_id:
                phases = t.get("kill_chain_phases", [])
                return [p["phase_name"].replace("-", " ").title() for p in phases]
    return []


def get_technique_name(technique_id: str) -> str:
    src = get_attack_src()
    for t in src.get_techniques(remove_revoked_deprecated=True):
        for ref in t.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id") == technique_id:
                return t.get("name", technique_id)
    return technique_id
