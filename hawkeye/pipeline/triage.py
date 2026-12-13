"""Shared model voting, evidence and retrospective evaluation for analyst batches."""
from types import SimpleNamespace

import numpy as np
import pandas as pd

from pipeline.detect import detect_anomalies
from pipeline.ml_engine import explain_instance_prediction
from pipeline.score import apply_risk_scores
from pipeline.threat_intel import map_mitre_and_cia


def evaluate(labels, flags):
    truth = pd.to_numeric(labels, errors="coerce")
    valid = truth.isin([0, 1])
    return {
        "labelled": int(valid.sum()),
        "flagged": int(flags.sum()),
        "true_positives": int(((truth == 1) & flags).sum()),
        "false_positives": int(((truth == 0) & flags).sum()),
        "missed": int(((truth == 1) & ~flags).sum()),
        "true_negatives": int(((truth == 0) & ~flags).sum()),
    }


def triage(frame, artifacts=None):
    """Compare the old batch detector and the selected policy on exactly the same rows."""
    result = detect_anomalies(frame)
    baseline = result.is_flagged.copy()
    labels = frame.get("binary_label", pd.Series(index=frame.index, dtype=float))
    evidence = {}
    models = artifacts["models"] if artifacts else {}
    names = artifacts["preprocessor"].feature_names if artifacts else []
    voting = bool(names) and set(names).issubset(frame) and all(
        key in models for key in ("random_forest", "xgboost", "isolation_forest")
    )
    result["prediction"] = "anomaly"
    if voting:
        values = frame[names].to_numpy()
        forest = models["random_forest"]
        rf = forest.predict_proba(values)[:, 1]
        xgb = models["xgboost"].predict_proba(values)[:, 1]
        anomaly = models["isolation_forest"].decision_function(values)
        votes = (rf >= .5).astype(int) + (xgb >= .5) + (anomaly < 0)
        result["anomaly_score"] = anomaly
        result["is_flagged"] = votes >= 2
        multi = artifacts.get("multiclass")
        if multi and (votes >= 2).any():
            predicted = multi["model"].predict(values[votes >= 2])
            result.loc[result.is_flagged, "prediction"] = multi["encoder"].inverse_transform(predicted)
        # sklearn recomputes forest-wide importances on every property access.
        weights = SimpleNamespace(feature_importances_=forest.feature_importances_)
        for pos in np.flatnonzero(votes >= 2):
            idx = frame.index[pos]
            features = explain_instance_prediction(frame.loc[idx].to_dict(),
                                                    artifacts["preprocessor"], weights, top_k=3)
            evidence[idx] = {"votes": int(votes[pos]), "rf": float(rf[pos]),
                             "xgb": float(xgb[pos]), "outlier": bool(anomaly[pos] < 0),
                             "drivers": [f["reason"] for f in features]}
    result = apply_risk_scores(result)
    if voting:
        # Agreement sets a severity floor while the existing impact score can raise it.
        result.loc[votes == 3, "severity"] = result.loc[votes == 3, "severity"].clip(lower=4)
        result.loc[votes == 2, "severity"] = result.loc[votes == 2, "severity"].clip(lower=3)
    report = {"policy": "Majority vote" if voting else "Batch Isolation Forest",
              "baseline": evaluate(labels, baseline), "selected": evaluate(labels, result.is_flagged)}
    return result, evidence, report


def build_alert(row, evidence):
    """Use model output or flow heuristics for the mapping, never the reference class."""
    alert = {key: str(row.get(key, "")) for key in (
        "src", "dst", "timestamp", "explanation", "aws_region", "instance_id", "vpc_id", "action"
    )}
    for name, source in (("protocol", "protocol_type"), ("service", "service"), ("flag", "flag")):
        alert[name] = str(row.get(source + "_original", row.get(source, "unknown")))
    alert.update(bytes_sent=int(row.get("bytes_sent", 0)), bytes_recv=int(row.get("bytes_recv", 0)),
                 severity=int(row["severity"]), anomaly_score=round(float(row["anomaly_score"]), 6),
                 label=str(row.get("prediction", "anomaly")), evidence=evidence)
    mapping = {**row.to_dict(), "label": alert["label"]}
    alert.update(map_mitre_and_cia(mapping))
    return alert
