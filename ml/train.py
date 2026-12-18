#!/usr/bin/env python3
"""Train the anomaly model and export it for the browser.

    python3 ml/train.py

Reads the feature matrix produced by the detector's own extractor
(ml/artifacts/training-set.json, written by `npm run features`) and writes:

    ml/artifacts/model.json         the model the console uses, trained on everything
    ml/artifacts/folds.json         one model per campaign, each trained without it,
                                    so the evaluation can ask "would this have been
                                    found if we had never seen this attack before?"
    ml/artifacts/train-report.json  what training actually measured

The corpus is small and written by one person, so the numbers are an upper bound
on how this would behave on traffic nobody staged. That is stated on the research
page rather than buried here.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
ART = ROOT / "ml" / "artifacts"
THRESHOLDS = [round(0.02 + 0.01 * i, 2) for i in range(97)]


def counts(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def scores_from(c: dict) -> dict:
    tp, fp, fn = c["tp"], c["fp"], c["fn"]
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {**c, "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4)}


def build() -> Pipeline:
    return Pipeline(
        [
            ("scale", StandardScaler()),
            ("model", LogisticRegression(C=0.1, class_weight="balanced", max_iter=4000, random_state=20261218)),
        ]
    )


def export(pipeline: Pipeline) -> dict:
    scaler: StandardScaler = pipeline.named_steps["scale"]
    model: LogisticRegression = pipeline.named_steps["model"]
    return {
        "mean": [round(float(v), 6) for v in scaler.mean_],
        "scale": [round(float(v), 6) for v in scaler.scale_],
        "coef": [round(float(v), 6) for v in model.coef_[0]],
        "intercept": round(float(model.intercept_[0]), 6),
    }


def main() -> None:
    payload = json.loads((ART / "training-set.json").read_text())
    names = payload["feature_names"]
    rows = payload["rows"]

    X = np.array([r["f"] for r in rows], dtype=float)
    y = np.array([1 if r["campaign"] else 0 for r in rows], dtype=int)
    campaign = np.array([r["campaign"] or "" for r in rows])
    campaigns = sorted({c for c in campaign if c})
    benign = campaign == ""

    fold_models = []
    per_campaign = {}
    pooled_at = {t: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for t in THRESHOLDS}

    for index, held_out in enumerate(campaigns):
        train = campaign != held_out
        test_attack = campaign == held_out
        pipeline = build()
        pipeline.fit(X[train], y[train])

        attack_scores = pipeline.predict_proba(X[test_attack])[:, 1]
        benign_scores = pipeline.predict_proba(X[benign])[:, 1]

        fold_models.append(
            {
                "index": index,
                "held_out_campaign": held_out,
                "train_events": int(train.sum()),
                "test_attack_events": int(test_attack.sum()),
                **export(pipeline),
            }
        )
        per_campaign[held_out] = {
            "events": int(test_attack.sum()),
            "scores": [round(float(s), 4) for s in attack_scores],
        }

        for threshold in THRESHOLDS:
            tp = int((attack_scores >= threshold).sum())
            fp = int((benign_scores >= threshold).sum())
            pooled_at[threshold]["tp"] += tp
            pooled_at[threshold]["fp"] += fp
            pooled_at[threshold]["fn"] += int(test_attack.sum()) - tp
            pooled_at[threshold]["tn"] += int(benign.sum()) - fp

    scored = {t: scores_from(c) for t, c in pooled_at.items()}
    best_threshold = max(scored, key=lambda t: (scored[t]["f1"], -t))
    best = scored[best_threshold]

    for held_out, info in per_campaign.items():
        hits = sum(1 for s in info["scores"] if s >= best_threshold)
        info["caught"] = hits
        info["recall"] = round(hits / info["events"], 4) if info["events"] else 0.0
        info["mean_score"] = round(float(np.mean(info["scores"])), 4) if info["scores"] else 0.0
        del info["scores"]

    final = build()
    final.fit(X, y)
    final_export = export(final)

    model = {
        "trained_by": "ml/train.py",
        "trained_on": {
            "events": int(len(rows)),
            "attack_events": int(y.sum()),
            "campaigns": len(campaigns),
            "features": names,
        },
        "feature_names": names,
        **final_export,
        "threshold": best_threshold,
        "threshold_chosen_on": "pooled leave-one-campaign-out scores",
    }

    fold_of_event = {}
    for index, held_out in enumerate(campaigns):
        for i in np.where(campaign == held_out)[0]:
            fold_of_event[rows[int(i)]["id"]] = index

    report = {
        "generated_by": "ml/train.py",
        "corpus_seed": payload["corpus_seed"],
        "n_events": int(len(rows)),
        "n_attack_events": int(y.sum()),
        "n_benign_events": int(benign.sum()),
        "n_campaigns": len(campaigns),
        "design": (
            "leave one campaign out: 8 models, each trained on the day minus one campaign and "
            "applied to that campaign and to all benign traffic"
        ),
        "threshold": best_threshold,
        "pooled": best,
        "per_campaign": per_campaign,
        "threshold_curve": [{"threshold": t, **scored[t]} for t in THRESHOLDS],
        "coefficients": sorted(
            [{"feature": n, "weight": round(float(w), 4)} for n, w in zip(names, final_export["coef"])],
            key=lambda c: -abs(c["weight"]),
        ),
    }

    (ART / "model.json").write_text(json.dumps(model, indent=2) + "\n")
    (ART / "folds.json").write_text(json.dumps({"folds": fold_models, "fold_of_event": fold_of_event}) + "\n")
    (ART / "train-report.json").write_text(json.dumps(report, indent=2) + "\n")

    print(f"events {report['n_events']}  attack {report['n_attack_events']}  campaigns {report['n_campaigns']}")
    print(f"threshold {best_threshold}: precision {best['precision']}  recall {best['recall']}  F1 {best['f1']}")
    for cid, info in per_campaign.items():
        print(f"  {cid}: caught {info['caught']}/{info['events']}  mean score {info['mean_score']}")
    print("weights:", ", ".join(f"{c['feature']} {c['weight']:+.2f}" for c in report["coefficients"][:6]))


if __name__ == "__main__":
    main()
