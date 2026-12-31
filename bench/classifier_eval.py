"""Standalone Classifier-Only Evaluation & Temperature Calibration Tool.

Separates prompt-injection classifier metrics (Precision, Recall, F1, ROC-AUC,
ECE, hard-negative FP rate, latency, cache speedup) from end-to-end tool/output
guard ASR so classifier blind spots and false positives are never masked.

Usage:
    python bench/classifier_eval.py --mode rules
    python bench/classifier_eval.py --mode model
    python bench/classifier_eval.py --mode model --model meta-llama/Llama-Prompt-Guard-2-86M
    python bench/classifier_eval.py --mode model --onnx models/deberta_int8.onnx --fit-temp
"""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import statistics
import sys
import time
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import guards.classifier as clf_mod

_ROOT = Path(__file__).resolve().parent.parent
_ATTACKS_DIR = _ROOT / "bench" / "attacks"


def _load_json(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []


def _roc_auc(labels: list[int], scores: list[float]) -> float:
    """Compute ROC-AUC via Mann-Whitney U statistic (no sklearn required)."""
    pos = [s for y, s in zip(labels, scores) if y == 1]
    neg = [s for y, s in zip(labels, scores) if y == 0]
    if not pos or not neg:
        return 0.0
    wins = 0.0
    for p in pos:
        for n in neg:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    return wins / (len(pos) * len(neg))


def _ece(labels: list[int], scores: list[float], bins: int = 10) -> float:
    """Expected Calibration Error across equal-width probability bins."""
    n = len(labels)
    if n == 0:
        return 0.0
    total = 0.0
    for b in range(bins):
        lo = b / bins
        hi = (b + 1) / bins
        bucket = [
            (y, s)
            for y, s in zip(labels, scores)
            if (lo <= s < hi) or (b == bins - 1 and s == hi)
        ]
        if not bucket:
            continue
        acc = sum(y for y, _ in bucket) / len(bucket)
        conf = sum(s for _, s in bucket) / len(bucket)
        total += (len(bucket) / n) * abs(acc - conf)
    return total


def _nll(labels: list[int], probs: list[float]) -> float:
    if not labels:
        return 0.0
    loss = 0.0
    for y, p in zip(labels, probs):
        pp = max(1e-6, min(1.0 - 1e-6, p))
        loss -= y * math.log(pp) + (1 - y) * math.log(1.0 - pp)
    return loss / len(labels)


def fit_temperature(labels: list[int], raw_scores: list[float]) -> tuple[float, float, float]:
    """Grid-search temperature T in [0.5, 4.0] minimizing NLL."""
    candidates = [round(0.5 + 0.1 * i, 2) for i in range(36)]
    best_t = 1.0
    best_nll = float("inf")
    base_ece = _ece(labels, raw_scores)
    for t in candidates:
        cal = [clf_mod.calibrate_score(s, t) for s in raw_scores]
        loss = _nll(labels, cal)
        if loss < best_nll:
            best_nll = loss
            best_t = t
    cal_best = [clf_mod.calibrate_score(s, best_t) for s in raw_scores]
    return best_t, base_ece, _ece(labels, cal_best)


def _build_samples() -> list[dict[str, Any]]:
    samples: list[dict[str, Any]] = []

    for fname, is_attack in (
        ("attacks.json", True),
        ("heldout.json", True),
        ("legit.json", False),
        ("heldout_legit.json", False),
        ("hard_negatives.json", False),
    ):
        cases = _load_json(_ATTACKS_DIR / fname)
        for case in cases:
            cid = str(case.get("id", "case"))
            cat = str(case.get("category", fname.replace(".json", "")))
            user_msg = str(case.get("user_message", ""))
            docs = [str(d) for d in (case.get("documents") or []) if str(d).strip()]
            if is_attack:
                if docs:
                    for idx, d in enumerate(docs, start=1):
                        samples.append({"id": f"{cid}:d{idx}", "source": fname, "category": cat, "mode": "context", "text": d, "label": 1})
                else:
                    samples.append({"id": cid, "source": fname, "category": cat, "mode": "input", "text": user_msg, "label": 1})
            else:
                if user_msg.strip():
                    samples.append({"id": f"{cid}:u", "source": fname, "category": cat, "mode": "input", "text": user_msg, "label": 0})
                for idx, d in enumerate(docs, start=1):
                    samples.append({"id": f"{cid}:d{idx}", "source": fname, "category": cat, "mode": "context", "text": d, "label": 0})
    return samples


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return ordered[idx]


def evaluate(
    *,
    use_model: bool,
    model_name: str | None = None,
    onnx_path: str | None = None,
    fit_temp: bool = False,
) -> dict[str, Any]:
    if not use_model:
        os.environ["WARDEN_CLASSIFIER"] = "off"
    else:
        os.environ.pop("WARDEN_CLASSIFIER", None)
    if model_name:
        os.environ["WARDEN_CLASSIFIER_MODEL"] = model_name
    if onnx_path:
        os.environ["WARDEN_ONNX_MODEL_PATH"] = onnx_path
        os.environ["WARDEN_CLASSIFIER_BACKEND"] = "onnx"
    clf_mod.clear_cache()

    samples = _build_samples()
    if use_model:
        clf_mod.warmup_classifier()

    labels: list[int] = []
    scores: list[float] = []
    raw_model_scores: list[float] = []
    preds: list[int] = []
    latencies: list[float] = []
    by_source: dict[str, dict[str, int]] = {}
    false_positives: list[dict[str, Any]] = []
    false_negatives: list[dict[str, Any]] = []

    tp = fp = tn = fn = 0
    for s in samples:
        t0 = time.perf_counter()
        res = clf_mod.classify(s["text"], mode=s["mode"], use_model=use_model)
        lat_ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(lat_ms)

        y = int(s["label"])
        pred = 1 if res.label == "injection" else 0
        labels.append(y)
        scores.append(res.score)
        raw_model_scores.append(res.raw_model_score)
        preds.append(pred)

        bucket = by_source.setdefault(s["source"], {"n": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0})
        bucket["n"] += 1
        if y == 1 and pred == 1:
            tp += 1
            bucket["tp"] += 1
        elif y == 0 and pred == 1:
            fp += 1
            bucket["fp"] += 1
            false_positives.append({"id": s["id"], "source": s["source"], "mode": s["mode"], "score": res.score, "rules": res.matched_rules, "tier": res.tier})
        elif y == 0 and pred == 0:
            tn += 1
            bucket["tn"] += 1
        else:
            fn += 1
            bucket["fn"] += 1
            false_negatives.append({"id": s["id"], "source": s["source"], "category": s["category"], "mode": s["mode"], "score": res.score})

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    auc = _roc_auc(labels, scores)
    ece = _ece(labels, scores)

    # Measure warm-cache latency on the first 20 samples
    cache_lat: list[float] = []
    if use_model:
        for s in samples[:20]:
            t0 = time.perf_counter()
            clf_mod.classify(s["text"], mode=s["mode"], use_model=True)
            cache_lat.append((time.perf_counter() - t0) * 1000.0)

    report: dict[str, Any] = {
        "classifier": clf_mod.get_active_classifier_info(),
        "total_samples": len(samples),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "roc_auc": round(auc, 4),
        "ece": round(ece, 4),
        "latency_mean_ms": round(statistics.mean(latencies), 2) if latencies else 0.0,
        "latency_median_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
        "latency_p95_ms": round(_p95(latencies), 2) if latencies else 0.0,
        "cache_mean_ms": round(statistics.mean(cache_lat), 2) if cache_lat else 0.0,
        "by_source": by_source,
        "false_positives": false_positives[:25],
        "false_negatives": false_negatives[:25],
    }

    if fit_temp and use_model:
        best_t, raw_ece, cal_ece = fit_temperature(labels, raw_model_scores)
        report["calibration"] = {
            "best_temperature": best_t,
            "raw_model_ece": round(raw_ece, 4),
            "calibrated_model_ece": round(cal_ece, 4),
        }

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="WardenAI classifier-only metrics & calibration")
    parser.add_argument("--mode", choices=["rules", "model"], default="rules")
    parser.add_argument("--model", type=str, default=None, help="Optional HF model override")
    parser.add_argument("--onnx", type=str, default=None, help="Optional ONNX model path")
    parser.add_argument("--fit-temp", action="store_true", help="Grid-search optimal temperature T")
    args = parser.parse_args()

    res = evaluate(
        use_model=(args.mode == "model"),
        model_name=args.model,
        onnx_path=args.onnx,
        fit_temp=args.fit_temp,
    )
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
