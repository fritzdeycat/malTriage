from __future__ import annotations
import logging
import threading
import uuid
from datetime import datetime, timezone

from flask import Blueprint, request, jsonify, Response

from .job_store import job_store
from ..pipeline import run_pipeline, PipelineError
from ..config import load_config
from ..models.job import JobStatus

logger = logging.getLogger(__name__)
triage_bp = Blueprint("triage", __name__, url_prefix="/api/triage")

_config = None


def _get_config():
    global _config
    if _config is None:
        _config = load_config()
    return _config


@triage_bp.route("/", methods=["POST"])
def submit_triage():
    if "file" not in request.files:
        return jsonify({"error": "No file field in request"}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "Empty filename"}), 400
    file_bytes = f.read()
    config = _get_config()
    if len(file_bytes) > config.upload_max_bytes:
        return jsonify({"error": f"File exceeds {config.upload_max_bytes // (1024*1024)}MB limit"}), 413
    if len(file_bytes) == 0:
        return jsonify({"error": "Empty file"}), 400
    job_id = str(uuid.uuid4())
    job_store.create_job(job_id, f.filename)
    threading.Thread(
        target=_run_pipeline_async,
        args=(job_id, file_bytes, f.filename, config),
        daemon=True,
    ).start()
    return jsonify({"job_id": job_id, "status": "PENDING"}), 202


@triage_bp.route("/<job_id>", methods=["GET"])
def get_job_status(job_id: str):
    job = job_store.get_job(job_id)
    if job is None:
        return jsonify({"error": "Job not found"}), 404
    return jsonify({
        "job_id": job.job_id, "status": job.status.value,
        "file_name": job.file_name, "submitted_at": job.submitted_at,
        "completed_at": job.completed_at, "error": job.error,
        "metadata": job.metadata,
    })


@triage_bp.route("/<job_id>/report", methods=["GET"])
def download_report(job_id: str):
    job = job_store.get_job(job_id)
    if job is None:
        return jsonify({"error": "Job not found"}), 404
    if job.status != JobStatus.COMPLETE:
        return jsonify({"error": f"Report not ready, status: {job.status.value}"}), 409
    sha_prefix = job.metadata.get("sha256", "unknown")[:8]
    return Response(
        job.pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="MalTriage_{sha_prefix}.pdf"'},
    )


def _run_pipeline_async(job_id: str, file_bytes: bytes, file_name: str, config) -> None:
    job_store.update_job(job_id, status=JobStatus.RUNNING)
    try:
        pdf_bytes, metadata = run_pipeline(file_bytes, file_name, config)
        job_store.update_job(
            job_id, status=JobStatus.COMPLETE, pdf_bytes=pdf_bytes,
            metadata=metadata, completed_at=datetime.now(timezone.utc).isoformat(),
        )
        logger.info("Job %s complete", job_id)
    except (PipelineError, Exception) as exc:
        stage = exc.stage if isinstance(exc, PipelineError) else "unknown"
        logger.error("Job %s failed at %s: %s", job_id, stage, exc)
        job_store.update_job(
            job_id, status=JobStatus.FAILED, error=str(exc),
            completed_at=datetime.now(timezone.utc).isoformat(),
        )
