"""
HawkEye-AI — Anomaly Detection

Uses scikit-learn's Isolation Forest to flag anomalous network log entries
across NSL-KDD, UNSW-NB15, and AWS VPC Flow Log telemetry.
"""

from typing import List
import pandas as pd
from sklearn.ensemble import IsolationForest


# Numeric features used for anomaly detection (supports NSL-KDD, UNSW-NB15, & Cloud Flow)
NSL_KDD_FEATURES = [
    "duration",
    "bytes_sent", "bytes_recv",
    "packets", "src_port", "dst_port",
    "land", "wrong_fragment", "urgent",
    "hot", "num_failed_logins", "logged_in",
    "count", "srv_count",
    "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]

UNSW_NB15_FEATURES = [
    "duration", "spkts", "dpkts", "bytes_sent", "bytes_recv", "rate",
    "sttl", "dttl", "sload", "dload", "sloss", "dloss", "sinpkt", "dinpkt",
    "sjit", "djit", "swin", "stcpb", "dtcpb", "dwin", "tcprtt", "synack",
    "ackdat", "smean", "dmean", "trans_depth", "response_body_len",
    "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "is_ftp_login", "ct_ftp_cmd",
    "ct_flw_http_mthd", "ct_src_ltm", "ct_srv_dst", "is_sm_ips_ports",
]

# Combined canonical feature list (deduplicated preserving order)
DETECTION_FEATURES: List[str] = list(dict.fromkeys(NSL_KDD_FEATURES + UNSW_NB15_FEATURES))

EXCLUDED_COLUMNS = {
    "id", "label", "binary_label", "attack_cat", "timestamp", "src", "dst",
    "is_flagged", "anomaly_score", "severity", "explanation", "playbook",
    "geo_country", "geo_city", "geo_lat", "geo_lon", "mitre_technique_id",
}


def get_detection_features(df: pd.DataFrame) -> List[str]:
    """
    Get the list of usable numeric detection features from the given DataFrame.
    Prioritizes known DETECTION_FEATURES, with intelligent fallback to any
    valid numeric columns excluding metadata and identifiers.
    """
    available = [f for f in DETECTION_FEATURES if f in df.columns]
    if available:
        return available

    # Fallback to any numeric columns not in excluded set
    numeric_cols = [
        c for c in df.select_dtypes(include="number").columns
        if c.lower() not in EXCLUDED_COLUMNS
    ]
    return numeric_cols


def detect_anomalies(
    df: pd.DataFrame,
    contamination: float = 0.15,
    random_state: int = 42,
) -> pd.DataFrame:
    """
    Fit an Isolation Forest on numeric features and flag anomalies.

    Args:
        df:            Cleaned DataFrame from the ingestion stage.
        contamination: Expected proportion of anomalies in the data.
        random_state:  Seed for reproducibility.

    Returns:
        The input DataFrame with two new columns appended:
            - anomaly_score (float): raw decision function score from
              Isolation Forest (more negative = more anomalous).
            - is_flagged (bool): True for entries classified as anomalous.
    """
    result = df.copy()

    # Select only features that exist in this DataFrame
    available_features = get_detection_features(result)

    if not available_features:
        raise ValueError(
            "No detection features found in DataFrame. "
            f"Expected at least some of: {DETECTION_FEATURES[:5]}"
        )

    X = result[available_features].fillna(0).values

    # Fit Isolation Forest
    iso_forest = IsolationForest(
        contamination=contamination,
        random_state=random_state,
        n_estimators=100,
        n_jobs=-1,
    )
    iso_forest.fit(X)

    # decision_function: higher = more normal, lower = more anomalous
    # predict: +1 for inliers, -1 for outliers
    result["anomaly_score"] = iso_forest.decision_function(X)
    predictions = iso_forest.predict(X)
    result["is_flagged"] = predictions == -1

    return result
