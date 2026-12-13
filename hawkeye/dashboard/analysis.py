"""Local flow import and immutable analysis snapshots."""
import io
from datetime import datetime, timezone
from ipaddress import IPv4Address

import numpy as np
import pandas as pd
from pipeline.detect import DETECTION_FEATURES
from pipeline.ingest import ingest
from pipeline.triage import triage, build_alert

REQUIRED = {"src", "dst", "timestamp", "protocol_type", "service", "bytes_sent", "bytes_recv"}
OPTIONAL = {"flag", "aws_region", "instance_id", "vpc_id", "action", "binary_label", "label"}


def parse_csv(raw, aws=False):
    if b"\0" in raw or len(raw.split(b"\n", 1)[0]) > 4096:
        raise ValueError("Use a UTF-8 CSV with one header row.")
    frame = pd.read_csv(io.BytesIO(raw), nrows=5001, keep_default_na=False)
    frame = frame.rename(columns={"protocol": "protocol_type", "src_bytes": "bytes_sent",
                                  "dst_bytes": "bytes_recv"})
    missing = REQUIRED - set(frame)
    if missing or frame.columns.duplicated().any():
        raise ValueError("Check CSV headers. Required fields include " + ", ".join(sorted(REQUIRED)))
    frame = frame.loc[:, frame.columns.isin(REQUIRED | OPTIONAL | set(DETECTION_FEATURES))].copy()
    if not 10 <= len(frame) <= 5000:
        raise ValueError("Import 10 to 5,000 flows.")
    for field in ("src", "dst"):
        frame[field] = frame[field].map(lambda value: str(IPv4Address(str(value))))
    frame["timestamp"] = pd.to_datetime(frame.timestamp.astype(str), utc=True, format="ISO8601").map(
        lambda stamp: stamp.isoformat())
    for field in set(frame) & set(DETECTION_FEATURES):
        values = pd.to_numeric(frame[field])
        if not values.between(0, 1e18).all() or not np.isfinite(values).all():
            raise ValueError("Invalid values in " + field)
        frame[field] = values
    for field in ("service", "protocol_type", "flag", "instance_id", "vpc_id", "action", "aws_region"):
        if field in frame and not frame[field].astype(str).str.fullmatch(r"[\w./:-]{1,80}").all():
            raise ValueError("Invalid values in " + field)
    if "binary_label" in frame or "label" in frame:
        label = frame.get("binary_label", frame.get("label")).astype(str).str.strip().str.lower()
        frame["binary_label"] = (label.ne("normal").astype(int) if aws else
                                 label.map({"normal": 0, "attack": 1, "0": 0, "1": 1}).fillna(-1))
        frame = frame.drop(columns=["label"], errors="ignore")
    return frame


def analyze_frame(frame, model, source, digest, run):
    clean, batch_hash = ingest(frame)
    if len(clean) < 10:
        raise ValueError("At least ten distinct flows are required.")
    scored, evidence, report = triage(clean, model)
    return {"metadata": dict(total_logs_processed=len(clean), original=len(frame),
                             generated_at=datetime.now(timezone.utc).isoformat(), batch_hash=batch_hash,
                             evaluation=report, source=source, digest=digest, run=run),
            "alerts": [build_alert(row, evidence.get(i)) for i, row in scored[scored.is_flagged].iterrows()]}
