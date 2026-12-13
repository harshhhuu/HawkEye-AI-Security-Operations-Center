"""HTTP interface for the local analyst console."""
import hashlib
import json
from functools import lru_cache
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from uuid import uuid4
from typing import Literal

import pandas as pd
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from auth.roles import get_role_permissions
from cloud.aws_remediation import AWSRemediationEngine
from cloud.aws_s3 import archive_alerts_to_s3
from dashboard import review
from dashboard.review import STATE_DIR, dismissed_alerts, set_dismissed
from pipeline.score import risk_score, score_components
from pipeline.threat_intel import map_mitre_and_cia

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dashboard/web/dist"
app = FastAPI(docs_url=None, redoc_url=None)


def require_admin(role):
    if not get_role_permissions(role)["can_dismiss"]:
        raise HTTPException(403, "Switch to the admin demo role to perform this action.")


def load_batch(expected=None):
    if expected:
        saved = review.saved_batch(expected)
        if saved:
            return expected, saved
    try:
        raw = (ROOT / "alerts.json").read_bytes()
        data = json.loads(raw)
        rows = data["alerts"]
        if not isinstance(rows, list) or not isinstance(data.get("metadata"), dict):
            raise ValueError
        if any(not isinstance(row, dict) or row.get("severity") not in range(1, 6) for row in rows):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        raise HTTPException(503, "Unable to read alerts.json. Check the pipeline export and retry.")
    batch = hashlib.sha256(raw).hexdigest()
    if expected and expected != batch:
        raise HTTPException(409, "A new batch is available. Refresh before continuing.")
    return batch, data


@app.get("/_stcore/health")
def health():
    return {"status": "ok"}


@app.get("/api/incidents")
def incidents(batch: str = ""):
    batch, data = load_batch(batch)
    metadata = data["metadata"]
    return {"batch": batch, "rows": data["alerts"], "dismissed": sorted(dismissed_alerts(batch)),
            "logs": metadata.get("total_logs_processed"), "hash": metadata.get("batch_hash"),
            "generated": metadata.get("generated_at"), "history": review.history(batch),
            "evaluation": metadata.get("evaluation"), "batches": review.batches(),
            "source": metadata.get("source", "export"), "run": metadata.get("run"),
            "digest": metadata.get("digest"), "original": metadata.get("original")}


def incident(batch, index):
    _, data = load_batch(batch)
    if not 0 <= index < len(data["alerts"]):
        raise HTTPException(404, "Incident unavailable.")
    return data["alerts"][index]


@app.put("/api/incidents/{batch}/{index}")
def disposition(batch: str, index: int, dismissed: bool, x_role: str = Header("viewer")):
    require_admin(x_role)
    incident(batch, index)
    set_dismissed(batch, index, dismissed)
    return sorted(dismissed_alerts(batch))


@app.post("/api/incidents/{batch}/{index}/explain")
def explain(batch: str, index: int):
    from pipeline.explain import explain_alert
    return explain_alert(pd.Series(incident(batch, index)))


class Review(BaseModel):
    status: Literal["Open", "Investigating", "Confirmed", "False positive", "Resolved", "Dismissed"]
    note: str = Field(default="", max_length=1500)
    version: int = Field(ge=0)
    simulate: bool = False


@app.post("/api/incidents/{batch}/{index}/review")
def save_review(batch: str, index: int, change: Review, x_role: str = Header("viewer")):
    require_admin(x_role)
    row = incident(batch, index)
    note = change.note.strip()
    if change.simulate:
        result = simulate(Simulation(action="VPC", target="acl-demo", secondary=row["src"], batch=batch), x_role)
        if result.get("status") != "SUCCESS":
            raise HTTPException(422, "Simulation failed.")
        note = f"Simulated VPC block for {row['src']} on acl-demo. No cloud changes. {note}".strip()
    try:
        review.record(batch, index, change.status, note, change.version)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return incidents(batch)


class Flow(BaseModel):
    src: IPv4Address
    dst: IPv4Address
    protocol: Literal["tcp", "udp", "icmp", "ospf"]
    service: Literal["ssh", "http", "ftp", "telnet", "dns", "smtp", "private", "other"]
    flag: Literal["S0", "SF", "REJ", "RSTO", "RSTR"]
    label: Literal["probe", "dos", "exploits", "backdoor", "fuzzers", "normal"]
    bytes_sent: int = Field(ge=0, le=10000000)
    bytes_recv: int = Field(ge=0, le=10000000)
    num_failed_logins: int = Field(ge=0, le=50)
    root_shell: bool
    anomaly_score: float = Field(ge=-0.5, le=0.2)
    ai: bool


@app.post("/api/score")
def score(flow: Flow):
    from pipeline.playbooks import generate_playbook
    row = flow.model_dump(mode="json")
    row.update(protocol_type=flow.protocol, service_original=flow.service,
               flag_original=flow.flag, su_attempted=int(flow.root_shell))
    row["severity"] = risk_score(pd.Series(row))
    likelihood, impact = score_components(pd.Series(row))
    row.update(map_mitre_and_cia(row))
    if flow.ai:
        from pipeline.explain import explain_alert
        row["explanation"] = explain_alert(pd.Series(row))
    return dict(row, likelihood=likelihood, impact=impact, playbook=generate_playbook(row))


class Simulation(BaseModel):
    action: Literal["EC2", "IAM", "S3", "VPC", "Archive"]
    target: str = ""
    secondary: str = ""
    batch: str


@app.post("/api/cloud")
def simulate(request: Simulation, x_role: str = Header("viewer")):
    require_admin(x_role)
    if request.action == "Archive":
        _, data = load_batch(request.batch)
        return archive_alerts_to_s3(data, bucket_name="hawkeye-soc-incident-archives", dry_run=True)
    engine = AWSRemediationEngine(force_simulation=True)
    actions = {"EC2": engine.quarantine_ec2_instance, "IAM": engine.revoke_iam_credentials,
               "S3": engine.block_s3_public_access, "VPC": engine.block_vpc_nacl_ip}
    args = [request.target.strip()]
    if request.action != "S3":
        args.append(request.secondary.strip())
    if not all(args):
        raise HTTPException(422, "Complete all target fields.")
    if request.action == "VPC":
        try:
            IPv4Address(args[1])
        except ValueError:
            raise HTTPException(422, "Enter a valid IPv4 address.")
    return actions[request.action](*args, dry_run=True)


RUNS = STATE_DIR / "runs"
TRAINING = Lock()


def model_directory(run: str):
    if run == "baseline":
        return ROOT / "models"
    if len(run) != 32 or any(c not in "0123456789abcdef" for c in run):
        raise HTTPException(404, "Unknown training run.")
    return RUNS / run


@lru_cache(maxsize=2)
def artifacts(run: str):
    from pipeline.ml_engine import load_ml_artifacts
    result = load_ml_artifacts(str(model_directory(run)))
    if not result:
        raise HTTPException(503, "Model files unavailable. Run train_ml.py and retry.")
    return result


@app.get("/api/models")
def models(run: str = "baseline"):
    from pipeline.ml_engine import PRESET_FLOW_PROFILES
    try:
        metadata = json.loads((model_directory(run) / "benchmark_summary.json").read_text("utf8"))
    except (OSError, ValueError):
        raise HTTPException(503, "Benchmark results unavailable. Check the model directory.")
    runs = sorted(RUNS.glob("*/benchmark_summary.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    return {**metadata, "profiles": PRESET_FLOW_PROFILES,
            "runs": [p.parent.name for p in runs if len(p.parent.name) == 32]}


@app.post("/api/predict")
def predict(flow: dict[str, float], run: str = "baseline"):
    from pipeline.ml_engine import predict_flow_sample
    model = artifacts(run)
    return predict_flow_sample(flow, model["models"], model["preprocessor"], model["multiclass"])


def dataset(size):
    from data.loader import load_unsw_nb15
    try:
        return load_unsw_nb15(str(ROOT / "data/UNSW_NB15_testing-set.csv"), sample_size=size)
    except (OSError, ValueError):
        raise HTTPException(503, "The UNSW-NB15 sample could not be loaded.")


@app.get("/api/pca")
@lru_cache(maxsize=3)
def projection(size: int = 800):
    from pipeline.ml_engine import compute_pca_projection
    if size not in (400, 800, 1500):
        raise HTTPException(422, "Choose 400, 800 or 1500 records.")
    return compute_pca_projection(dataset(size), max_samples=size)


class Training(BaseModel):
    samples: int = Field(ge=1000, le=10000)
    holdout: float = Field(ge=0.15, le=0.35)
    trees: int = Field(ge=30, le=120)
    contamination: float = Field(ge=0.05, le=0.25)


@app.post("/api/train")
def train(settings: Training, x_role: str = Header("viewer")):
    require_admin(x_role)
    from pipeline.ml_engine import (train_benchmark_arena, train_multiclass_attack_classifier,
                                    compute_pca_projection, save_ml_artifacts)
    if not TRAINING.acquire(blocking=False):
        raise HTTPException(409, "Training already in progress. Refresh the run list when it finishes.")
    try:
        frame = dataset(settings.samples)
        arena = train_benchmark_arena(frame, test_size=settings.holdout,
                                      contamination=settings.contamination, forest_trees=settings.trees)
        classes = train_multiclass_attack_classifier(frame, test_size=settings.holdout)
        pca = compute_pca_projection(frame)
        run = uuid4().hex
        RUNS.mkdir(parents=True, exist_ok=True)
        # Publish a complete run in one rename so other reviewers never see partial files.
        with TemporaryDirectory(dir=RUNS) as staging:
            save_ml_artifacts(staging, arena, classes, pca)
            summary = Path(staging) / "benchmark_summary.json"
            metadata = json.loads(summary.read_text("utf8"))
            metadata["settings"] = settings.model_dump()
            summary.write_text(json.dumps(metadata), encoding="utf8")
            Path(staging).rename(RUNS / run)
        return {"run": run}
    finally:
        TRAINING.release()


class Analysis(BaseModel):
    source: Literal["sample", "aws", "csv"]
    content: str = Field(default="", max_length=4194304)
    name: str = Field(default="Imported flows", max_length=100)
    run: str = "baseline"


@app.post("/api/analyze")
def analyze(request: Analysis, x_role: str = Header("viewer")):
    from dashboard.analysis import analyze_frame, parse_csv
    from pipeline.detect import UNSW_NB15_FEATURES
    require_admin(x_role)
    source = request.source
    if source == "sample":
        frame = dataset(500)
        raw = frame.drop(columns=["src", "dst", "timestamp"]).to_csv(index=False).encode()
        name = "UNSW-NB15 sample"
    else:
        raw = ((ROOT / "data/aws_cloud_sample.csv").read_bytes() if source == "aws"
               else request.content.encode("utf8"))
        name = "AWS sample" if source == "aws" else request.name.strip() or "Imported flows"
        try:
            frame = parse_csv(raw, source == "aws")
        except (ValueError, TypeError, OverflowError) as exc:
            raise HTTPException(422, "Check IPv4 addresses, ISO timestamps and numeric fields. " + str(exc)[:180])
    digest = hashlib.sha256(raw).hexdigest()
    run = request.run if set(UNSW_NB15_FEATURES).issubset(frame) else None
    model = artifacts(run) if run else None
    version = (model_directory(run) / "benchmark_summary.json").read_bytes() if run else b""
    key = hashlib.sha256(f"vote-v1:{source}:{digest}:{run}".encode() + version).hexdigest()
    if not review.saved_batch(key):
        try:
            payload = analyze_frame(frame, model, source, digest, run)
        except ValueError as exc:
            raise HTTPException(422, str(exc)[:180])
        review.store_batch(key, name, payload)
    return {"batch": key}


app.mount("/assets", StaticFiles(directory=DIST / "assets", check_dir=False))


@app.get("/")
@app.get("/{page}")
@app.get("/incidents/{index}")
def console():
    return FileResponse(DIST / "index.html")
