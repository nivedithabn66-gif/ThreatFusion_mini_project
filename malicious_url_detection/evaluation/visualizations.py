"""Visualization utilities for Malicious URL Detection."""

from __future__ import annotations

from pathlib import Path
from typing import Dict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import auc, precision_recall_curve, roc_curve

from src.config import REPORTS_DIR

sns.set_theme(style="whitegrid", palette="deep")


def _ensure_dir(output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def plot_class_distribution(
    m_counts: Dict[int, int],
    p_counts: Dict[int, int],
    combined_counts: Dict[int, int],
    output_dir: Path = REPORTS_DIR,
    filename: str = "class_distribution.png",
) -> Path:
    """Plot class distribution across Mendeley, PhiUSIIL, and Combined deduplicated datasets."""
    _ensure_dir(output_dir)
    rows = []
    for name, counts in [("Mendeley", m_counts), ("PhiUSIIL", p_counts), ("Combined (Dedup)", combined_counts)]:
        rows.append({"Dataset": name, "Class": "BENIGN (0)", "Count": counts.get(0, 0)})
        rows.append({"Dataset": name, "Class": "PHISHING (1)", "Count": counts.get(1, 0)})
    df_plot = pd.DataFrame(rows)

    fig, ax = plt.subplots(figsize=(8.5, 5))
    sns.barplot(data=df_plot, x="Dataset", y="Count", hue="Class", palette=["#2ecc71", "#e74c3c"], ax=ax)
    for container in ax.containers:
        ax.bar_label(container, fmt="%d", padding=3, fontsize=9)
    ax.set_title("URL Dataset Class Distribution (Standardized Labels)", fontsize=13, fontweight="bold")
    ax.set_ylabel("Number of Unique URLs")
    plt.tight_layout()
    out_path = output_dir / filename
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path


def plot_confusion_matrix(
    cm: np.ndarray,
    title: str = "Phishing URL Confusion Matrix (Test Set)",
    output_dir: Path = REPORTS_DIR,
    filename: str = "confusion_matrix.png",
) -> Path:
    _ensure_dir(output_dir)
    fig, ax = plt.subplots(figsize=(6, 5))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=["BENIGN", "PHISHING"],
        yticklabels=["BENIGN", "PHISHING"],
        ax=ax,
    )
    ax.set_xlabel("Predicted Label", fontweight="bold")
    ax.set_ylabel("True Label", fontweight="bold")
    ax.set_title(title, fontsize=12, fontweight="bold")
    plt.tight_layout()
    out_path = output_dir / filename
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path


def plot_roc_curves(
    roc_data: Dict[str, Dict[str, np.ndarray]],
    output_dir: Path = REPORTS_DIR,
    filename: str = "roc_curve.png",
) -> Path:
    _ensure_dir(output_dir)
    fig, ax = plt.subplots(figsize=(7, 5.5))
    for name, d in roc_data.items():
        fpr, tpr, _ = roc_curve(d["y_true"], d["y_prob"])
        roc_auc = auc(fpr, tpr)
        ax.plot(fpr, tpr, lw=2, label=f"{name} (AUC = {roc_auc:.4f})")
    ax.plot([0, 1], [0, 1], "k--", lw=1)
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate (Phishing Recall)")
    ax.set_title("ROC Curves – Malicious URL Detection (Test Set)", fontsize=12, fontweight="bold")
    ax.legend(loc="lower right")
    plt.tight_layout()
    out_path = output_dir / filename
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path


def plot_precision_recall_curves(
    pr_data: Dict[str, Dict[str, np.ndarray]],
    output_dir: Path = REPORTS_DIR,
    filename: str = "precision_recall_curve.png",
) -> Path:
    _ensure_dir(output_dir)
    fig, ax = plt.subplots(figsize=(7, 5.5))
    for name, d in pr_data.items():
        precision, recall, _ = precision_recall_curve(d["y_true"], d["y_prob"])
        pr_auc = auc(recall, precision)
        ax.plot(recall, precision, lw=2, label=f"{name} (PR-AUC = {pr_auc:.4f})")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Precision-Recall Curves – Malicious URL Detection (Test Set)", fontsize=12, fontweight="bold")
    ax.legend(loc="lower left")
    plt.tight_layout()
    out_path = output_dir / filename
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path


def plot_feature_importance(
    imp_df: pd.DataFrame,
    top_n: int = 20,
    output_dir: Path = REPORTS_DIR,
    filename: str = "feature_importance.png",
) -> Path:
    _ensure_dir(output_dir)
    top = imp_df.head(top_n).iloc[::-1]
    fig, ax = plt.subplots(figsize=(9, max(5, 0.35 * len(top))))
    ax.barh(top["feature"], top["importance"], color="#16a085")
    ax.set_xlabel("Importance Score")
    ax.set_title("Top URL Lexical Features by Importance", fontsize=12, fontweight="bold")
    plt.tight_layout()
    out_path = output_dir / filename
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path


def plot_model_comparison(
    comp_df: pd.DataFrame,
    output_dir: Path = REPORTS_DIR,
    filename: str = "model_comparison.png",
) -> Path:
    _ensure_dir(output_dir)
    metrics = ["accuracy", "precision", "recall", "macro_f1", "roc_auc", "pr_auc"]
    melted = comp_df.melt(id_vars=["model"], value_vars=metrics, var_name="metric", value_name="score")
    fig, ax = plt.subplots(figsize=(10, 5.5))
    sns.barplot(data=melted, x="metric", y="score", hue="model", ax=ax)
    ax.set_ylim(0, 1.05)
    ax.set_title("URL Model Comparison (Test Set)", fontsize=12, fontweight="bold")
    ax.set_ylabel("Score")
    plt.tight_layout()
    out_path = output_dir / filename
    fig.savefig(out_path, dpi=150)
    plt.close(fig)
    return out_path
