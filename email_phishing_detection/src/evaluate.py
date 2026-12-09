"""Evaluation metrics and visualization generators for Email Phishing Detection."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import (
    accuracy_score,
    auc,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

sns.set_theme(style="whitegrid", palette="deep")

MODULE_DIR = Path(__file__).resolve().parent.parent
PLOTS_DIR = MODULE_DIR / "evaluation" / "plots"


def evaluate_binary_email_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    """Compute binary phishing classification metrics including PR-AUC, ROC-AUC, FPR, and FNR."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    metrics: Dict[str, Any] = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "fpr": fpr,
        "fnr": fnr,
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "confusion_matrix": cm.tolist(),
        "classification_report": classification_report(
            y_true, y_pred, target_names=["LEGITIMATE", "PHISHING"], output_dict=True, zero_division=0
        ),
    }
    if y_prob is not None and len(np.unique(y_true)) > 1:
        metrics["roc_auc"] = float(roc_auc_score(y_true, y_prob))
        metrics["pr_auc"] = float(average_precision_score(y_true, y_prob))
    else:
        metrics["roc_auc"] = 0.0
        metrics["pr_auc"] = 0.0
    return metrics


def plot_class_distribution(legit_count: int, phish_count: int, plots_dir: Path = PLOTS_DIR) -> Path:
    plots_dir.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(6.5, 4.5))
    labels = ["LEGITIMATE (Enron)", "PHISHING (Nazario)"]
    counts = [legit_count, phish_count]
    bars = ax.bar(labels, counts, color=["#2ecc71", "#e74c3c"], width=0.5)
    for bar, cnt in zip(bars, counts):
        pct = 100.0 * cnt / max(sum(counts), 1)
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height(), f"{cnt:,}\n({pct:.1f}%)", ha="center", va="bottom", fontweight="bold")
    ax.set_title("Email Dataset Class Distribution (Cleaned)", fontsize=12, fontweight="bold")
    ax.set_ylabel("Number of Emails")
    plt.tight_layout()
    out = plots_dir / "class_distribution.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return out


def plot_confusion_matrix(cm: np.ndarray, title: str, plots_dir: Path = PLOTS_DIR) -> Path:
    plots_dir.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(6, 5))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=["LEGITIMATE", "PHISHING"], yticklabels=["LEGITIMATE", "PHISHING"], ax=ax)
    ax.set_xlabel("Predicted Label", fontweight="bold")
    ax.set_ylabel("True Label", fontweight="bold")
    ax.set_title(title, fontsize=12, fontweight="bold")
    plt.tight_layout()
    out = plots_dir / "confusion_matrix.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return out


def plot_roc_curves(roc_data: Dict[str, Dict[str, np.ndarray]], plots_dir: Path = PLOTS_DIR) -> Path:
    plots_dir.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(7, 5.5))
    for name, d in roc_data.items():
        fpr, tpr, _ = roc_curve(d["y_true"], d["y_prob"])
        ax.plot(fpr, tpr, lw=2, label=f"{name} (AUC = {auc(fpr, tpr):.4f})")
    ax.plot([0, 1], [0, 1], "k--", lw=1)
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate (Phishing Recall)")
    ax.set_title("ROC Curves – Email Phishing Detection (Test Set)", fontsize=12, fontweight="bold")
    ax.legend(loc="lower right")
    plt.tight_layout()
    out = plots_dir / "roc_curve.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return out


def plot_pr_curves(pr_data: Dict[str, Dict[str, np.ndarray]], plots_dir: Path = PLOTS_DIR) -> Path:
    plots_dir.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(7, 5.5))
    for name, d in pr_data.items():
        prec, rec, _ = precision_recall_curve(d["y_true"], d["y_prob"])
        ax.plot(rec, prec, lw=2, label=f"{name} (PR-AUC = {auc(rec, prec):.4f})")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Precision-Recall Curves – Email Phishing Detection (Test Set)", fontsize=12, fontweight="bold")
    ax.legend(loc="lower left")
    plt.tight_layout()
    out = plots_dir / "precision_recall_curve.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return out


def plot_model_comparison(comp_df: pd.DataFrame, plots_dir: Path = PLOTS_DIR) -> Path:
    plots_dir.mkdir(parents=True, exist_ok=True)
    metrics = ["accuracy", "precision", "recall", "macro_f1", "roc_auc", "pr_auc"]
    melted = comp_df.melt(id_vars=["model"], value_vars=metrics, var_name="metric", value_name="score")
    fig, ax = plt.subplots(figsize=(9.5, 5))
    sns.barplot(data=melted, x="metric", y="score", hue="model", ax=ax)
    ax.set_ylim(0, 1.05)
    ax.set_title("Email Phishing Model Comparison (Test Set)", fontsize=12, fontweight="bold")
    ax.set_ylabel("Score")
    plt.tight_layout()
    out = plots_dir / "model_comparison.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return out
