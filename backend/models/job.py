from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from .static_result import StaticAnalysisResult
from .mitre_mapping import MitreMapping


class JobStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETE = "COMPLETE"
    FAILED = "FAILED"


@dataclass
class TriageJob:
    job_id: str
    status: JobStatus
    file_name: str
    submitted_at: str
    completed_at: Optional[str] = None
    error: Optional[str] = None
    static_result: Optional[StaticAnalysisResult] = None
    mitre_mapping: Optional[MitreMapping] = None
    pdf_bytes: Optional[bytes] = None
    metadata: dict = field(default_factory=dict)
