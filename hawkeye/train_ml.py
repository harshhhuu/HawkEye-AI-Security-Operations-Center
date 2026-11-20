"""
HawkEye-AI — Machine Learning Model Training & Evaluation CLI

Trains, benchmarks, and registers:
  1. Unsupervised Anomaly Detectors (Isolation Forest)
  2. Supervised Binary Classifiers (Random Forest, XGBoost, Logistic Regression, MLP)
  3. Multi-Class Attack Taxonomy Classifier (UNSW-NB15 10-class family categorization)
  4. 2D Principal Component Analysis (PCA) projection
  5. Explainable AI (XAI) feature baselines & model registry

Usage:
    python train_ml.py [--sample-size 5000] [--data-path PATH] [--output-dir models/]
"""

import os
import sys
import argparse
import time

# Ensure hawkeye root is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from data.loader import load_logs, try_load
from pipeline.ml_engine import (
    train_benchmark_arena,
    train_multiclass_attack_classifier,
    compute_pca_projection,
    save_ml_artifacts,
)


def print_table_row(cols, widths, alignments=None):
    if alignments is None:
        alignments = ["<"] * len(cols)
    formatted = []
    for col, width, align in zip(cols, widths, alignments):
        if align == ">":
            formatted.append(f"{str(col):>{width}}")
        elif align == "^":
            formatted.append(f"{str(col):^{width}}")
        else:
            formatted.append(f"{str(col):<{width}}")
    print(" | ".join(formatted))


def main():
    parser = argparse.ArgumentParser(
        description="HawkEye-AI — Train and benchmark Machine Learning models."
    )
    parser.add_argument(
        "--data-path",
        type=str,
        default=None,
        help="Path to training dataset (.csv). Defaults to UNSW_NB15 in data/.",
    )
    parser.add_argument(
        "--sample-size",
        type=int,
        default=6000,
        help="Sample size for training (default: 6000, use 0 for full dataset).",
    )
    parser.add_argument(
        "--test-split",
        type=float,
        default=0.25,
        help="Holdout test split ratio (default: 0.25).",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=None,
        help="Directory to save trained model artifacts (default: hawkeye/models).",
    )

    args = parser.parse_args()
    hawkeye_dir = os.path.dirname(os.path.abspath(__file__))
    output_dir = args.output_dir or os.path.join(hawkeye_dir, "models")
    effective_sample = None if (args.sample_size == 0 or args.sample_size is None) else args.sample_size

    print("=" * 80)
    print("  🦅 HawkEye-AI — Machine Learning Research & Training Workbench")
    print("=" * 80)
    print()

    # Step 1: Ingest Dataset
    print(f"[1/4] Loading dataset (sample size: {effective_sample or 'FULL'})...")
    if args.data_path:
        df = load_logs(args.data_path, sample_size=effective_sample)
    else:
        data_dir = os.path.join(hawkeye_dir, "data")
        df = try_load(data_dir, sample_size=effective_sample)

    print(f"      Total records loaded: {len(df)}")
    if "label" in df.columns:
        counts = df["label"].value_counts().head(5).to_dict()
        print(f"      Top target distribution: {counts}")
    print()

    # Step 2: Binary Benchmark Arena
    print("[2/4] Training Model Benchmark Arena (Isolation Forest, RF, XGBoost, LR, MLP)...")
    t0 = time.time()
    arena = train_benchmark_arena(df, test_size=args.test_split)
    total_arena_time = time.time() - t0
    print(f"      Arena training completed in {total_arena_time:.2f}s.")
    print()

    # Display Leaderboard Table
    print("-" * 80)
    print("  🏆 MODEL BENCHMARK LEADERBOARD (Hold-Out Test Evaluation)")
    print("-" * 80)
    headers = ["Model", "Type", "Accuracy", "Precision", "Recall", "F1", "ROC-AUC", "Latency"]
    widths = [22, 22, 8, 9, 8, 8, 8, 8]
    aligns = ["<", "<", ">", ">", ">", ">", ">", ">"]

    print_table_row(headers, widths, aligns)
    print("-" * 80)

    for _, res in arena["benchmark_metrics"].items():
        row = [
            res["model_name"][:22],
            res["model_type"][:22],
            f"{res['accuracy']:.1%}",
            f"{res['precision']:.1%}",
            f"{res['recall']:.1%}",
            f"{res['f1_score']:.1%}",
            f"{res['roc_auc']:.3f}",
            f"{res['inference_latency_ms']:.2f}ms",
        ]
        print_table_row(row, widths, aligns)
    print("-" * 80)
    print()

    # Step 3: Multi-Class Attack Taxonomy Classifier
    print("[3/4] Training Multi-Class Cyber Attack Family Classifier...")
    mc_results = train_multiclass_attack_classifier(df, test_size=args.test_split)
    if "error" not in mc_results:
        print(f"      Multi-Class Overall Accuracy: {mc_results['accuracy']:.1%}")
        print(f"      Weighted F1-Score:           {mc_results['weighted_f1']:.1%}")
        print(f"      Classes recognized ({len(mc_results['class_names'])}): {', '.join(mc_results['class_names'])}")
    else:
        print(f"      Skipped multi-class: {mc_results['error']}")
    print()

    # Step 4: 2D PCA Dimensionality Reduction
    print("[4/4] Computing 2D Principal Component Analysis (PCA) projection...")
    pca_results = compute_pca_projection(df, max_samples=min(1500, len(df)))
    print(f"      PC1 Variance Explained: {pca_results['pc1_variance']:.1%}")
    print(f"      PC2 Variance Explained: {pca_results['pc2_variance']:.1%}")
    print(f"      Cumulative 2D Variance: {pca_results['total_variance_explained']:.1%}")
    print()

    # Persist Artifacts
    print(f"Saving serialized models & benchmarks to: {output_dir}...")
    save_ml_artifacts(output_dir, arena, mc_results, pca_results)
    print("  Artifacts registered successfully:")
    print("    - isolation_forest.joblib")
    print("    - random_forest.joblib")
    if "xgboost" in arena["trained_models"]:
        print("    - xgboost.joblib")
    print("    - logistic_regression.joblib")
    print("    - mlp_neural_network.joblib")
    print("    - multiclass_rf.joblib & multiclass_encoder.joblib")
    print("    - preprocessor.joblib & scaler.joblib")
    print("    - benchmark_summary.json")
    print()
    print("=" * 80)
    print("  ML Engine Training Pipeline Complete!")
    print("=" * 80)


if __name__ == "__main__":
    main()
