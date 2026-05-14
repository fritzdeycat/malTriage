from __future__ import annotations
from dataclasses import dataclass


@dataclass(frozen=True)
class TechniqueHit:
    tactic: str
    technique_id: str
    technique_name: str
    confidence: float
    rationale: str
    url: str


@dataclass(frozen=True)
class MitreMapping:
    techniques: tuple[TechniqueHit, ...]
    tactics_summary: tuple[str, ...]
    llm_model: str
    mapping_timestamp: str
