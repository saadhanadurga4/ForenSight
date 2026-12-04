from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from backend.core.jobs import get_job, list_jobs

jobs_bp = Blueprint("jobs", __name__, url_prefix="/api/jobs")


def _get_db_path() -> Path:
    return current_app.config["DB_PATH"]


@jobs_bp.get("")
def list_jobs_endpoint():
    case_id = request.args.get("case_id")
    jobs = list_jobs(_get_db_path(), case_id=case_id)
    return jsonify({"jobs": jobs}), 200


@jobs_bp.get("/<job_id>")
def get_job_endpoint(job_id: str):
    job = get_job(_get_db_path(), job_id)
    return jsonify(job), 200
