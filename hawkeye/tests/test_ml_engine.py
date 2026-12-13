"""
HawkEye-AI — Machine Learning Engine Test Suite

Validates:
  1. Preprocessing, scaling, and feature baseline extraction
  2. Multi-Model Benchmark Arena (Isolation Forest, RF, XGBoost, LR, MLP)
  3. Multi-Class Cyber Attack Taxonomy Classifier
  4. 2D Latent Space Projection (PCA)
  5. Explainable AI (XAI) feature attribution calculation
  6. Model artifact persistence (joblib serialization & registry)
  7. Real-time packet inference engine & preset simulation
"""

import os
import pytest
import numpy as np
import pandas as pd

from pipeline.ml_engine import (
    MLPreprocessor,
    extract_binary_labels,
    extract_multiclass_labels,
    train_benchmark_arena,
    train_multiclass_attack_classifier,
    compute_pca_projection,
    explain_instance_prediction,
    predict_flow_sample,
    save_ml_artifacts,
    load_ml_artifacts,
    PRESET_FLOW_PROFILES,
)
from data.loader import try_load


@pytest.fixture(scope="module")
def sample_ml_data():
    """Load a modest sample of UNSW-NB15 / synthetic telemetry for fast test execution."""
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data_dir = os.path.join(project_root, "data")
    df = try_load(data_dir, sample_size=400)
    return df


class TestMLPreprocessor:
    """Test feature scaling, baseline mean/std calculations, and imputation."""

    def test_fit_transform(self, sample_ml_data):
        prep = MLPreprocessor(scaler_type="robust")
        prep.fit(sample_ml_data)

        assert prep.is_fitted
        assert len(prep.feature_names) > 0
        assert len(prep.feature_means) == len(prep.feature_names)
        assert len(prep.feature_stds) == len(prep.feature_names)

        X = prep.transform(sample_ml_data)
        assert X.shape[0] == len(sample_ml_data)
        assert X.shape[1] == len(prep.feature_names)
        assert not np.isnan(X).any()

    def test_missing_column_handling(self, sample_ml_data):
        prep = MLPreprocessor().fit(sample_ml_data)
        partial_df = sample_ml_data.iloc[:5].drop(columns=[prep.feature_names[0]])
        X_partial = prep.transform(partial_df)
        assert X_partial.shape[1] == len(prep.feature_names)


class TestLabelExtraction:
    """Test binary and multi-class target extraction."""

    def test_binary_labels(self, sample_ml_data):
        y_bin = extract_binary_labels(sample_ml_data)
        assert len(y_bin) == len(sample_ml_data)
        assert set(np.unique(y_bin)).issubset({0, 1})

    def test_multiclass_labels(self, sample_ml_data):
        y_multi, encoder = extract_multiclass_labels(sample_ml_data)
        assert len(y_multi) == len(sample_ml_data)
        assert len(encoder.classes_) >= 2


class TestBenchmarkArena:
    """Test side-by-side training and evaluation of multiple ML models."""

    def test_train_benchmark_arena(self, sample_ml_data):
        arena = train_benchmark_arena(sample_ml_data, test_size=0.25)
        metrics = arena["benchmark_metrics"]

        # Verify key models are present
        assert "isolation_forest" in metrics
        assert "random_forest" in metrics
        assert "logistic_regression" in metrics
        assert "mlp_neural_network" in metrics

        # Verify standard metrics
        rf_m = metrics["random_forest"]
        assert 0.0 <= rf_m["accuracy"] <= 1.0
        assert 0.0 <= rf_m["precision"] <= 1.0
        assert 0.0 <= rf_m["recall"] <= 1.0
        assert 0.0 <= rf_m["f1_score"] <= 1.0
        assert 0.0 <= rf_m["roc_auc"] <= 1.0
        assert len(rf_m["confusion_matrix"]) == 2
        assert len(rf_m["top_features"]) > 0


class TestMultiClassClassifier:
    """Test multi-class attack category classification."""

    def test_multiclass_training(self, sample_ml_data):
        res = train_multiclass_attack_classifier(sample_ml_data, test_size=0.25)
        if "error" in res:
            pytest.skip(res["error"])

        assert 0.0 <= res["accuracy"] <= 1.0
        assert 0.0 <= res["weighted_f1"] <= 1.0
        assert len(res["class_names"]) >= 2
        assert len(res["per_class_metrics"]) == len(res["class_names"])
        assert hasattr(res["model"], "predict")


class TestPCAProjection:
    """Test 2D dimensionality reduction."""

    def test_pca_computation(self, sample_ml_data):
        pca_res = compute_pca_projection(sample_ml_data, max_samples=100)
        assert 0.0 <= pca_res["pc1_variance"] <= 1.0
        assert 0.0 <= pca_res["pc2_variance"] <= 1.0
        assert 0.0 <= pca_res["total_variance_explained"] <= 1.0
        assert len(pca_res["points"]) == 100
        assert "pc1" in pca_res["points"][0]
        assert "pc2" in pca_res["points"][0]


class TestArtifactPersistence:
    """Test model serialization, saving, and loading from disk."""

    def test_save_and_load_models(self, sample_ml_data, tmp_path):
        save_dir = str(tmp_path / "models_test")
        arena = train_benchmark_arena(sample_ml_data, test_size=0.25)
        mc = train_multiclass_attack_classifier(sample_ml_data, test_size=0.25)
        pca = compute_pca_projection(sample_ml_data, max_samples=100)

        save_ml_artifacts(save_dir, arena, mc, pca)

        loaded = load_ml_artifacts(save_dir)
        assert loaded is not None
        assert "random_forest" in loaded["models"]
        assert "isolation_forest" in loaded["models"]
        assert loaded["preprocessor"].is_fitted
        assert "benchmarks" in loaded["metadata"]


class TestFlowInferenceAndXAI:
    """Test real-time flow prediction and Explainable AI (XAI) feature attributions."""

    def test_preset_flow_prediction(self, sample_ml_data):
        arena = train_benchmark_arena(sample_ml_data, test_size=0.25)
        mc = train_multiclass_attack_classifier(sample_ml_data, test_size=0.25)

        test_flow = PRESET_FLOW_PROFILES["DDoS SYN Flood (Volumetric DoS)"]
        pred = predict_flow_sample(
            test_flow,
            arena["trained_models"],
            arena["preprocessor"],
            mc if "error" not in mc else None,
        )

        assert "isolation_forest" in pred
        assert "random_forest" in pred
        assert "local_xai_explanations" in pred
        assert len(pred["local_xai_explanations"]) > 0

        raw = [[test_flow.get(name, 0) for name in arena["preprocessor"].feature_names]]
        expected = arena["trained_models"]["random_forest"].predict_proba(raw)[0, 1]
        assert pred["random_forest"]["attack_probability"] == round(float(expected), 4)

        # Verify XAI explanations have statistical deviation reasoning
        top_exp = pred["local_xai_explanations"][0]
        assert "feature" in top_exp
        assert "contribution_score" in top_exp
        assert "reason" in top_exp

