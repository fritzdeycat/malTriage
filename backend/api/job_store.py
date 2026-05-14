from __future__ import annotations
import threading
import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional

from ..models.job import TriageJob, JobStatus


class InMemoryJobStore:
    def __init__(self, ttl_seconds: int = 3600) -> None:
        self._jobs: dict[str, TriageJob] = {}
        self._lock = threading.Lock()
        self._ttl = timedelta(seconds=ttl_seconds)

    def create_job(self, job_id: str, file_name: str) -> TriageJob:
        job = TriageJob(
            job_id=job_id,
            status=JobStatus.PENDING,
            file_name=file_name,
            submitted_at=datetime.now(timezone.utc).isoformat(),
        )
        with self._lock:
            self._evict_expired()
            self._jobs[job_id] = job
        return job

    def get_job(self, job_id: str) -> Optional[TriageJob]:
        with self._lock:
            return self._jobs.get(job_id)

    def update_job(self, job_id: str, **kwargs) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            for key, value in kwargs.items():
                setattr(job, key, value)

    def _evict_expired(self) -> None:
        cutoff = datetime.now(timezone.utc) - self._ttl
        stale = [
            jid for jid, job in self._jobs.items()
            if datetime.fromisoformat(job.submitted_at) < cutoff
        ]
        for jid in stale:
            del self._jobs[jid]


job_store = InMemoryJobStore()
