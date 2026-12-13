"""
HawkEye-AI — Comprehensive Machine Learning Engine & Research Workbench

Provides end-to-end ML capabilities for Network Intrusion Detection & Threat Telemetry:
  1. Multi-Model Benchmark Arena (Isolation Forest, Random Forest, XGBoost, Logistic Regression, MLP)
  2. Multi-Class Cyber Attack Family Classification (UNSW-NB15 attack taxonomy)
  3. Explainable AI (XAI) with Global Feature Importance & Local Instance Attributions
  4. Dimensionality Reduction (2D Principal Component Analysis - PCA)
  5. Model Serialization & Registry (joblib persistence in `models/`)
  6. Real-Time Interactive Flow Prediction & "What-If" Analysis Simulator
"""

import os
import json
import time
from typing import Dict, Any, List, Tuple, Optional
import numpy as np
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler, RobustScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.decomposition import PCA
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report,
    roc_curve,
    precision_recall_curve,
)

# Optional XGBoost import with safe fallback
try:
    from xgboost import XGBClassifier
    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

from pipeline.detect import get_detection_features, EXCLUDED_COLUMNS


# Default preset attack vectors for live "What-If" SOC simulation
PRESET_FLOW_PROFILES = {
    "Benign HTTPS Web Traffic (Normal)": {
        "duration": 0.85,
        "bytes_sent": 420,
        "bytes_recv": 12800,
        "spkts": 10,
        "dpkts": 14,
        "rate": 28.2,
        "sttl": 64,
        "dttl": 60,
        "sload": 3950.0,
        "dload": 120400.0,
        "sloss": 0,
        "dloss": 0,
        "swin": 255,
        "dwin": 255,
        "tcprtt": 0.015,
        "synack": 0.008,
        "ackdat": 0.007,
        "smean": 42,
        "dmean": 914,
        "ct_srv_src": 2,
        "ct_state_ttl": 0,
        "ct_dst_ltm": 1,
        "ct_src_dport_ltm": 1,
        "ct_dst_sport_ltm": 1,
        "ct_dst_src_ltm": 1,
    },
    "DDoS SYN Flood (Volumetric DoS)": {
        "duration": 0.002,
        "bytes_sent": 84,
        "bytes_recv": 0,
        "spkts": 600,
        "dpkts": 0,
        "rate": 300000.0,
        "sttl": 254,
        "dttl": 0,
        "sload": 33600000.0,
        "dload": 0.0,
        "sloss": 590,
        "dloss": 0,
        "swin": 0,
        "dwin": 0,
        "tcprtt": 0.0,
        "synack": 0.0,
        "ackdat": 0.0,
        "smean": 44,
        "dmean": 0,
        "ct_srv_src": 65,
        "ct_state_ttl": 2,
        "ct_dst_ltm": 48,
        "ct_src_dport_ltm": 48,
        "ct_dst_sport_ltm": 48,
        "ct_dst_src_ltm": 48,
    },
    "Reconnaissance Port Sweep (Nmap Scan)": {
        "duration": 0.012,
        "bytes_sent": 120,
        "bytes_recv": 0,
        "spkts": 3,
        "dpkts": 0,
        "rate": 250.0,
        "sttl": 254,
        "dttl": 0,
        "sload": 80000.0,
        "dload": 0.0,
        "sloss": 2,
        "dloss": 0,
        "swin": 1024,
        "dwin": 0,
        "tcprtt": 0.0,
        "synack": 0.0,
        "ackdat": 0.0,
        "smean": 40,
        "dmean": 0,
        "ct_srv_src": 1,
        "ct_state_ttl": 2,
        "ct_dst_ltm": 35,
        "ct_src_dport_ltm": 35,
        "ct_dst_sport_ltm": 1,
        "ct_dst_src_ltm": 1,
    },
    "Remote Code Execution / Buffer Overflow (Exploit)": {
        "duration": 3.42,
        "bytes_sent": 4850,
        "bytes_recv": 1240,
        "spkts": 38,
        "dpkts": 22,
        "rate": 17.5,
        "sttl": 62,
        "dttl": 252,
        "sload": 11345.0,
        "dload": 2900.0,
        "sloss": 4,
        "dloss": 2,
        "swin": 255,
        "dwin": 255,
        "tcprtt": 0.12,
        "synack": 0.065,
        "ackdat": 0.055,
        "smean": 127,
        "dmean": 56,
        "ct_srv_src": 12,
        "ct_state_ttl": 1,
        "ct_dst_ltm": 6,
        "ct_src_dport_ltm": 3,
        "ct_dst_sport_ltm": 2,
        "ct_dst_src_ltm": 4,
    },
    "Covert C2 Tunneling / Beaconing (Backdoor)": {
        "duration": 18.5,
        "bytes_sent": 1820,
        "bytes_recv": 1940,
        "spkts": 24,
        "dpkts": 26,
        "rate": 2.7,
        "sttl": 64,
        "dttl": 60,
        "sload": 780.0,
        "dload": 840.0,
        "sloss": 1,
        "dloss": 1,
        "swin": 255,
        "dwin": 255,
        "tcprtt": 0.045,
        "synack": 0.022,
        "ackdat": 0.023,
        "smean": 75,
        "dmean": 74,
        "ct_srv_src": 4,
        "ct_state_ttl": 0,
        "ct_dst_ltm": 2,
        "ct_src_dport_ltm": 1,
        "ct_dst_sport_ltm": 1,
        "ct_dst_src_ltm": 2,
    },
}


class MLPreprocessor:
    """
    Standardized Preprocessor for Cyber ML Datasets (UNSW-NB15 & Flow Logs).
    Handles feature extraction, imputation, scaling, and target encoding.
    """

    def __init__(self, scaler_type: str = "robust"):
        self.scaler_type = scaler_type
        self.scaler = RobustScaler() if scaler_type == "robust" else StandardScaler()
        self.feature_names: List[str] = []
        self.is_fitted = False
        self.feature_means: Dict[str, float] = {}
        self.feature_stds: Dict[str, float] = {}

    def fit(self, df: pd.DataFrame) -> "MLPreprocessor":
        self.feature_names = get_detection_features(df)
        X = df[self.feature_names].fillna(0).values
        self.scaler.fit(X)

        # Record feature baselines for Local Explainable AI
        for col in self.feature_names:
            series = pd.to_numeric(df[col], errors="coerce").fillna(0)
            self.feature_means[col] = float(series.mean())
            self.feature_stds[col] = float(series.std() if series.std() > 0 else 1.0)

        self.is_fitted = True
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        if not self.is_fitted:
            raise ValueError("Preprocessor has not been fitted yet.")

        # Ensure all required features exist, filling missing with 0
        missing = [f for f in self.feature_names if f not in df.columns]
        if missing:
            df = df.copy()
            for col in missing:
                df[col] = 0.0

        X = df[self.feature_names].fillna(0).values
        return self.scaler.transform(X)

    def fit_transform(self, df: pd.DataFrame) -> np.ndarray:
        return self.fit(df).transform(df)


def extract_binary_labels(df: pd.DataFrame) -> np.ndarray:
    """Derive standard binary ground truth: 1 for attack, 0 for normal/benign."""
    if "binary_label" in df.columns:
        return df["binary_label"].astype(int).values
    elif "label" in df.columns:
        return df["label"].astype(str).str.strip().str.lower().apply(
            lambda x: 0 if x in ("0", "normal", "benign") else 1
        ).values
    else:
        raise ValueError("DataFrame does not contain 'label' or 'binary_label' column.")


def extract_multiclass_labels(df: pd.DataFrame) -> Tuple[np.ndarray, LabelEncoder]:
    """Extract and encode multi-class attack categories (e.g. DoS, Exploits, Generic)."""
    target_col = "attack_cat" if "attack_cat" in df.columns else "label"
    raw_labels = df[target_col].astype(str).str.strip().str.capitalize().values
    encoder = LabelEncoder()
    y_encoded = encoder.fit_transform(raw_labels)
    return y_encoded, encoder


def evaluate_binary_classifier(
    name: str,
    model_type: str,
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: Optional[np.ndarray],
    train_time: float,
    inference_time_ms: float,
    feature_importances: Optional[List[Tuple[str, float]]] = None,
) -> Dict[str, Any]:
    """Calculate comprehensive evaluation metrics and ROC curves for binary classification."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()

    accuracy = accuracy_score(y_true, y_pred)
    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    auc = 0.5
    roc_curve_data = {}
    pr_curve_data = {}

    if y_prob is not None:
        try:
            auc = roc_auc_score(y_true, y_prob)
            fpr_arr, tpr_arr, _ = roc_curve(y_true, y_prob)
            p_arr, r_arr, _ = precision_recall_curve(y_true, y_prob)

            # Subsample curve data points for JSON serialization & smooth plotting
            sub_idx = np.linspace(0, len(fpr_arr) - 1, min(30, len(fpr_arr)), dtype=int)
            roc_curve_data = {
                "fpr": [round(float(fpr_arr[i]), 4) for i in sub_idx],
                "tpr": [round(float(tpr_arr[i]), 4) for i in sub_idx],
            }
            sub_pr = np.linspace(0, len(p_arr) - 1, min(30, len(p_arr)), dtype=int)
            pr_curve_data = {
                "precision": [round(float(p_arr[i]), 4) for i in sub_pr],
                "recall": [round(float(r_arr[i]), 4) for i in sub_pr],
            }
        except Exception:
            auc = 0.5

    result = {
        "model_name": name,
        "model_type": model_type,
        "accuracy": round(float(accuracy), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1_score": round(float(f1), 4),
        "specificity": round(float(specificity), 4),
        "false_positive_rate": round(float(fpr), 4),
        "roc_auc": round(float(auc), 4),
        "true_positives": int(tp),
        "false_positives": int(fp),
        "true_negatives": int(tn),
        "false_negatives": int(fn),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "train_time_sec": round(train_time, 3),
        "inference_latency_ms": round(inference_time_ms, 3),
        "roc_curve": roc_curve_data,
        "pr_curve": pr_curve_data,
    }

    if feature_importances:
        result["top_features"] = [
            (feat, round(float(imp), 4)) for feat, imp in feature_importances[:10]
        ]

    return result


def train_benchmark_arena(
    df: pd.DataFrame,
    test_size: float = 0.25,
    random_state: int = 42,
    contamination: float = 0.15,
    forest_trees: int = 60,
) -> Dict[str, Any]:
    """
    Train and benchmark multiple ML models side-by-side on ground truth telemetry:
      - Isolation Forest (Unsupervised)
      - Random Forest Classifier (Supervised Ensemble)
      - XGBoost Classifier (Gradient Boosting)
      - Logistic Regression (Linear L2 Baseline)
      - Multi-Layer Perceptron (Neural Network MLP)

    Returns a comprehensive benchmark dictionary.
    """
    preprocessor = MLPreprocessor(scaler_type="robust")
    preprocessor.fit(df)
    feature_names = preprocessor.feature_names

    X = df[feature_names].fillna(0).values
    y = extract_binary_labels(df)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )

    # Scaled variants for neural net & logistic regression
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    results = {}
    trained_models = {}

    # 1. Isolation Forest (Unsupervised Anomaly Detection)
    t0 = time.time()
    iso = IsolationForest(
        contamination=contamination,
        random_state=random_state,
        n_estimators=100,
        n_jobs=-1,
    )
    iso.fit(X_train)
    train_time_iso = time.time() - t0

    t0 = time.time()
    iso_preds = iso.predict(X_test)
    iso_scores = -iso.decision_function(X_test)
    inf_time_iso = (time.time() - t0) / len(X_test) * 1000

    y_pred_iso = (iso_preds == -1).astype(int)
    # Normalize decision scores to [0, 1] range for ROC
    s_min, s_max = iso_scores.min(), iso_scores.max()
    iso_prob = (iso_scores - s_min) / (s_max - s_min) if s_max > s_min else iso_scores

    results["isolation_forest"] = evaluate_binary_classifier(
        name="Isolation Forest",
        model_type="Unsupervised Ensemble",
        y_true=y_test,
        y_pred=y_pred_iso,
        y_prob=iso_prob,
        train_time=train_time_iso,
        inference_time_ms=inf_time_iso,
    )
    trained_models["isolation_forest"] = iso

    # 2. Random Forest Classifier (Supervised Tree Ensemble)
    t0 = time.time()
    rf = RandomForestClassifier(
        n_estimators=forest_trees,
        max_depth=12,
        random_state=random_state,
        n_jobs=-1,
        class_weight="balanced",
    )
    rf.fit(X_train, y_train)
    train_time_rf = time.time() - t0

    t0 = time.time()
    y_pred_rf = rf.predict(X_test)
    y_prob_rf = rf.predict_proba(X_test)[:, 1]
    inf_time_rf = (time.time() - t0) / len(X_test) * 1000

    importances_rf = sorted(
        zip(feature_names, rf.feature_importances_),
        key=lambda x: x[1],
        reverse=True,
    )

    results["random_forest"] = evaluate_binary_classifier(
        name="Random Forest",
        model_type="Supervised Tree Ensemble",
        y_true=y_test,
        y_pred=y_pred_rf,
        y_prob=y_prob_rf,
        train_time=train_time_rf,
        inference_time_ms=inf_time_rf,
        feature_importances=importances_rf,
    )
    trained_models["random_forest"] = rf

    # 3. XGBoost Classifier (Gradient Boosted Trees)
    if HAS_XGBOOST:
        t0 = time.time()
        xgb = XGBClassifier(
            n_estimators=60,
            max_depth=6,
            learning_rate=0.1,
            random_state=random_state,
            eval_metric="logloss",
            n_jobs=-1,
        )
        xgb.fit(X_train, y_train)
        train_time_xgb = time.time() - t0

        t0 = time.time()
        y_pred_xgb = xgb.predict(X_test)
        y_prob_xgb = xgb.predict_proba(X_test)[:, 1]
        inf_time_xgb = (time.time() - t0) / len(X_test) * 1000

        importances_xgb = sorted(
            zip(feature_names, xgb.feature_importances_),
            key=lambda x: x[1],
            reverse=True,
        )

        results["xgboost"] = evaluate_binary_classifier(
            name="XGBoost",
            model_type="Extreme Gradient Boosting",
            y_true=y_test,
            y_pred=y_pred_xgb,
            y_prob=y_prob_xgb,
            train_time=train_time_xgb,
            inference_time_ms=inf_time_xgb,
            feature_importances=importances_xgb,
        )
        trained_models["xgboost"] = xgb

    # 4. Logistic Regression (Interpretable Linear Baseline)
    t0 = time.time()
    lr = LogisticRegression(max_iter=300, random_state=random_state, C=1.0)
    lr.fit(X_train_scaled, y_train)
    train_time_lr = time.time() - t0

    t0 = time.time()
    y_pred_lr = lr.predict(X_test_scaled)
    y_prob_lr = lr.predict_proba(X_test_scaled)[:, 1]
    inf_time_lr = (time.time() - t0) / len(X_test) * 1000

    results["logistic_regression"] = evaluate_binary_classifier(
        name="Logistic Regression",
        model_type="Linear Regularized Baseline",
        y_true=y_test,
        y_pred=y_pred_lr,
        y_prob=y_prob_lr,
        train_time=train_time_lr,
        inference_time_ms=inf_time_lr,
    )
    trained_models["logistic_regression"] = lr

    # 5. Multi-Layer Perceptron (Neural Network)
    t0 = time.time()
    mlp = MLPClassifier(
        hidden_layer_sizes=(64, 32),
        max_iter=150,
        random_state=random_state,
        early_stopping=True,
    )
    mlp.fit(X_train_scaled, y_train)
    train_time_mlp = time.time() - t0

    t0 = time.time()
    y_pred_mlp = mlp.predict(X_test_scaled)
    y_prob_mlp = mlp.predict_proba(X_test_scaled)[:, 1]
    inf_time_mlp = (time.time() - t0) / len(X_test) * 1000

    results["mlp_neural_network"] = evaluate_binary_classifier(
        name="Multi-Layer Perceptron",
        model_type="Deep Feedforward Neural Net",
        y_true=y_test,
        y_pred=y_pred_mlp,
        y_prob=y_prob_mlp,
        train_time=train_time_mlp,
        inference_time_ms=inf_time_mlp,
    )
    trained_models["mlp_neural_network"] = mlp

    return {
        "benchmark_metrics": results,
        "trained_models": trained_models,
        "preprocessor": preprocessor,
        "scaler": scaler,
        "feature_names": feature_names,
        "sample_size": len(df),
        "test_size": len(X_test),
    }


def train_multiclass_attack_classifier(
    df: pd.DataFrame,
    test_size: float = 0.25,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    Train a Multi-Class Supervised Classifier to categorize attacks into
    the UNSW-NB15 taxonomy (Exploits, DoS, Fuzzers, Reconnaissance, Generic, etc.).
    """
    preprocessor = MLPreprocessor(scaler_type="robust")
    preprocessor.fit(df)
    feature_names = preprocessor.feature_names

    X = df[feature_names].fillna(0).values
    y_encoded, label_encoder = extract_multiclass_labels(df)
    class_names = list(label_encoder.classes_)

    if len(class_names) < 2:
        return {"error": "Multi-class classification requires at least two attack categories."}

    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=test_size, random_state=random_state, stratify=y_encoded
    )

    t0 = time.time()
    rf_multi = RandomForestClassifier(
        n_estimators=75,
        max_depth=14,
        random_state=random_state,
        n_jobs=-1,
        class_weight="balanced",
    )
    rf_multi.fit(X_train, y_train)
    train_time = time.time() - t0

    y_pred = rf_multi.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    macro_f1 = f1_score(y_test, y_pred, average="macro", zero_division=0)
    weighted_f1 = f1_score(y_test, y_pred, average="weighted", zero_division=0)

    # Per-class metrics
    report_dict = classification_report(
        y_test,
        y_pred,
        labels=list(range(len(class_names))),
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )

    per_class_metrics = []
    for cls in class_names:
        if cls in report_dict:
            per_class_metrics.append({
                "class": cls,
                "precision": round(report_dict[cls]["precision"], 3),
                "recall": round(report_dict[cls]["recall"], 3),
                "f1_score": round(report_dict[cls]["f1-score"], 3),
                "support": int(report_dict[cls]["support"]),
            })

    # Confusion matrix
    cm = confusion_matrix(y_test, y_pred, labels=range(len(class_names)))

    return {
        "model_name": "Multi-Class Random Forest (Attack Taxonomy)",
        "accuracy": round(float(accuracy), 4),
        "macro_f1": round(float(macro_f1), 4),
        "weighted_f1": round(float(weighted_f1), 4),
        "train_time_sec": round(train_time, 3),
        "class_names": class_names,
        "per_class_metrics": per_class_metrics,
        "confusion_matrix": cm.tolist(),
        "model": rf_multi,
        "encoder": label_encoder,
        "feature_names": feature_names,
    }


def compute_pca_projection(
    df: pd.DataFrame,
    max_samples: int = 1500,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    Compute 2D Principal Component Analysis (PCA) projection of high-dimensional
    telemetry to visualize cluster separation between Benign and Malicious traffic.
    """
    preprocessor = MLPreprocessor(scaler_type="standard")
    preprocessor.fit(df)
    feature_names = preprocessor.feature_names

    sample_df = df.copy()
    if len(sample_df) > max_samples:
        sample_df = sample_df.sample(n=max_samples, random_state=random_state).reset_index(drop=True)

    X = sample_df[feature_names].fillna(0).values
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    pca = PCA(n_components=2, random_state=random_state)
    coords = pca.fit_transform(X_scaled)

    var_ratio = pca.explained_variance_ratio_

    # Determine labels
    target_col = "attack_cat" if "attack_cat" in sample_df.columns else "label"
    labels = sample_df[target_col].astype(str).str.strip().str.capitalize().values if target_col in sample_df.columns else ["Unknown"] * len(sample_df)
    is_attack = extract_binary_labels(sample_df) if ("label" in sample_df.columns or "binary_label" in sample_df.columns) else [0] * len(sample_df)

    points = []
    for i in range(len(coords)):
        points.append({
            "pc1": round(float(coords[i, 0]), 3),
            "pc2": round(float(coords[i, 1]), 3),
            "category": str(labels[i]),
            "is_attack": int(is_attack[i]),
        })

    return {
        "pc1_variance": round(float(var_ratio[0]), 4),
        "pc2_variance": round(float(var_ratio[1]), 4),
        "total_variance_explained": round(float(var_ratio.sum()), 4),
        "points": points,
        "feature_names": feature_names,
    }


def explain_instance_prediction(
    instance_dict: Dict[str, Any],
    preprocessor: MLPreprocessor,
    rf_model: Any,
    top_k: int = 5,
) -> List[Dict[str, Any]]:
    """
    Local Instance-Level Explainable AI (XAI):
    Calculates feature attributions explaining WHY a specific packet/flow was flagged.
    Decomposes normalized deviation from baseline weighted by model feature importance.
    """
    if not hasattr(rf_model, "feature_importances_"):
        return []

    importances = rf_model.feature_importances_
    features = preprocessor.feature_names

    attributions = []
    for feat, imp in zip(features, importances):
        val = float(instance_dict.get(feat, 0.0))
        mean = preprocessor.feature_means.get(feat, 0.0)
        std = preprocessor.feature_stds.get(feat, 1.0)

        # Normalized Z-score deviation from benign baseline
        z_score = (val - mean) / std if std > 0 else 0.0
        # Contribution magnitude combines model sensitivity (importance) with empirical deviation
        contribution = abs(z_score) * imp

        direction = "Elevated" if z_score > 0 else "Suppressed"
        attributions.append({
            "feature": feat,
            "value": round(val, 2),
            "baseline_mean": round(mean, 2),
            "deviation_sigma": round(z_score, 2),
            "importance": round(float(imp), 4),
            "contribution_score": round(float(contribution), 4),
            "direction": direction,
            "reason": (
                f"{feat} is {direction.lower()} at {val:.1f} "
                f"({abs(z_score):.1f} std-dev from mean {mean:.1f})"
            ),
        })

    attributions.sort(key=lambda x: x["contribution_score"], reverse=True)
    return attributions[:top_k]


def predict_flow_sample(
    flow_dict: Dict[str, Any],
    models_dict: Dict[str, Any],
    preprocessor: MLPreprocessor,
    multiclass_dict: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Real-time end-to-end inference engine across Unsupervised Anomaly Detection,
    Supervised Binary Classification, Multi-Class Attack Classification, and XAI.
    """
    # Create single-row DataFrame
    df_sample = pd.DataFrame([flow_dict])
    # The tree ensembles train on raw columns. Scaling is reserved for LR and MLP.
    X = df_sample.reindex(columns=preprocessor.feature_names, fill_value=0).fillna(0).values

    results = {}

    # 1. Isolation Forest Anomaly Detection
    if "isolation_forest" in models_dict:
        iso = models_dict["isolation_forest"]
        raw_score = float(iso.decision_function(X)[0])
        is_anomaly = bool(iso.predict(X)[0] == -1)
        results["isolation_forest"] = {
            "is_anomaly": is_anomaly,
            "anomaly_score": round(raw_score, 4),
            "verdict": "ANOMALOUS (High Outlier Likelihood)" if is_anomaly else "NORMAL (Expected Baseline)",
        }

    # 2. Random Forest Supervised Prediction
    if "random_forest" in models_dict:
        rf = models_dict["random_forest"]
        rf_prob = float(rf.predict_proba(X)[0, 1])
        rf_pred = bool(rf_prob >= 0.5)
        results["random_forest"] = {
            "is_attack": rf_pred,
            "attack_probability": round(rf_prob, 4),
            "confidence_pct": round(rf_prob * 100, 1),
            "verdict": "MALICIOUS ATTACK" if rf_pred else "BENIGN TRAFFIC",
        }

        # Local Explainable AI attributions
        xai_exps = explain_instance_prediction(flow_dict, preprocessor, rf, top_k=5)
        results["random_forest"]["local_xai_explanations"] = xai_exps
        results["local_xai_explanations"] = xai_exps

    # 3. XGBoost Supervised Prediction
    if "xgboost" in models_dict:
        xgb = models_dict["xgboost"]
        xgb_prob = float(xgb.predict_proba(X)[0, 1])
        xgb_pred = bool(xgb_prob >= 0.5)
        results["xgboost"] = {
            "is_attack": xgb_pred,
            "attack_probability": round(xgb_prob, 4),
            "confidence_pct": round(xgb_prob * 100, 1),
            "verdict": "MALICIOUS ATTACK" if xgb_pred else "BENIGN TRAFFIC",
        }

    # 4. Multi-Class Attack Family Categorization
    if multiclass_dict and "model" in multiclass_dict and "encoder" in multiclass_dict:
        mc_model = multiclass_dict["model"]
        encoder = multiclass_dict["encoder"]
        pred_idx = mc_model.predict(X)[0]
        pred_class = encoder.inverse_transform([pred_idx])[0]

        probs = mc_model.predict_proba(X)[0]
        top_indices = np.argsort(probs)[::-1][:3]
        top_candidates = [
            {"class": encoder.inverse_transform([i])[0], "probability": round(float(probs[i]), 3)}
            for i in top_indices
        ]

        results["multiclass_taxonomy"] = {
            "predicted_attack_family": pred_class,
            "top_candidates": top_candidates,
        }

    return results


def save_ml_artifacts(
    artifacts_dir: str,
    arena_results: Dict[str, Any],
    multiclass_results: Optional[Dict[str, Any]] = None,
    pca_results: Optional[Dict[str, Any]] = None,
) -> None:
    """Serialize all trained ML models, preprocessors, and benchmarks to disk."""
    os.makedirs(artifacts_dir, exist_ok=True)

    # Save Preprocessor and Scaler
    if "preprocessor" in arena_results:
        joblib.dump(arena_results["preprocessor"], os.path.join(artifacts_dir, "preprocessor.joblib"))

    if "scaler" in arena_results:
        joblib.dump(arena_results["scaler"], os.path.join(artifacts_dir, "scaler.joblib"))

    # Save Models
    models = arena_results.get("trained_models", {})
    for name, model in models.items():
        joblib.dump(model, os.path.join(artifacts_dir, f"{name}.joblib"))

    # Save Multi-Class Model & Encoder
    if multiclass_results and "model" in multiclass_results:
        joblib.dump(multiclass_results["model"], os.path.join(artifacts_dir, "multiclass_rf.joblib"))
        joblib.dump(multiclass_results["encoder"], os.path.join(artifacts_dir, "multiclass_encoder.joblib"))

    # Save JSON Benchmarks & Metadata
    clean_benchmarks = arena_results.get("benchmark_metrics", {})
    output_meta = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sample_size": arena_results.get("sample_size", 0),
        "test_size": arena_results.get("test_size", 0),
        "feature_names": arena_results.get("feature_names", []),
        "benchmarks": clean_benchmarks,
    }

    if multiclass_results:
        output_meta["multiclass_benchmark"] = {
            "accuracy": multiclass_results.get("accuracy"),
            "macro_f1": multiclass_results.get("macro_f1"),
            "weighted_f1": multiclass_results.get("weighted_f1"),
            "per_class_metrics": multiclass_results.get("per_class_metrics"),
            "confusion_matrix": multiclass_results.get("confusion_matrix"),
            "class_names": multiclass_results.get("class_names"),
        }

    if pca_results:
        output_meta["pca_variance"] = {
            "pc1": pca_results.get("pc1_variance"),
            "pc2": pca_results.get("pc2_variance"),
            "total": pca_results.get("total_variance_explained"),
        }

    with open(os.path.join(artifacts_dir, "benchmark_summary.json"), "w", encoding="utf-8") as f:
        json.dump(output_meta, f, indent=2)


def load_ml_artifacts(artifacts_dir: str) -> Optional[Dict[str, Any]]:
    """Load serialized ML models, preprocessors, and benchmark metadata from disk."""
    summary_path = os.path.join(artifacts_dir, "benchmark_summary.json")
    prep_path = os.path.join(artifacts_dir, "preprocessor.joblib")

    if not os.path.exists(summary_path) or not os.path.exists(prep_path):
        return None

    try:
        with open(summary_path, "r", encoding="utf-8") as f:
            metadata = json.load(f)

        preprocessor = joblib.load(prep_path)

        models = {}
        for m_name in ["isolation_forest", "random_forest", "xgboost", "logistic_regression", "mlp_neural_network"]:
            m_path = os.path.join(artifacts_dir, f"{m_name}.joblib")
            if os.path.exists(m_path):
                models[m_name] = joblib.load(m_path)

        multiclass_dict = None
        mc_path = os.path.join(artifacts_dir, "multiclass_rf.joblib")
        enc_path = os.path.join(artifacts_dir, "multiclass_encoder.joblib")
        if os.path.exists(mc_path) and os.path.exists(enc_path):
            multiclass_dict = {
                "model": joblib.load(mc_path),
                "encoder": joblib.load(enc_path),
            }

        return {
            "metadata": metadata,
            "preprocessor": preprocessor,
            "models": models,
            "multiclass": multiclass_dict,
        }
    except Exception as e:
        print(f"Warning: Failed to load ML artifacts from {artifacts_dir}: {e}")
        return None
