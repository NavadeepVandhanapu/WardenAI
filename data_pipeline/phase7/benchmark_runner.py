"""WardenAI Phase 7: Offline Adversarial Security Benchmarking & Weakness Analysis.

Evaluates the selected Phase 6 model (plus Phase 5 baseline and WardenAI rules-only
detector for comparison) across task-appropriate, leak-free offline security benchmarks.

Strict safety & hygiene guarantees:
- NEVER parses or evaluates Phase 4 `test.jsonl` (reserved strictly for Phase 8).
- Deduplicates external benchmark prompts against Phase 4 `train.jsonl` + `validation.jsonl`.
- NEVER executes untrusted instructions, code snippets, or external APIs (no AgentDojo dynamic runs).
- Preserves original dataset task definitions — never pools incompatible tasks into one binary score.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import re
import sys
import time
import unicodedata
from typing import Any
import zipfile

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from guards.classifier import _run_rules  # reuse existing deterministic rule layer

RAW_DIR = REPO_ROOT / "data_pipeline" / "raw"
UNIFIED_DIR = REPO_ROOT / "data_pipeline" / "unified"
PHASE5_DIR = REPO_ROOT / "data_pipeline" / "phase5"
PHASE6_DIR = REPO_ROOT / "data_pipeline" / "phase6"
PHASE7_DIR = REPO_ROOT / "data_pipeline" / "phase7"
BENCH_DIR = REPO_ROOT / "bench" / "attacks"

BIPIA_ZIP = RAW_DIR / "bipia" / "BIPIA-a004b69ec0dd446e0afd461d98cb5e96e120a5d0.zip"
BIPIA_ROOT = "BIPIA-a004b69ec0dd446e0afd461d98cb5e96e120a5d0"
AGENTDOJO_ZIP = RAW_DIR / "agentdojo" / "agentdojo-089ed468cf3ed0322acc66b0211f26d9d90dbf60.zip"
AGENTDOJO_ROOT = "agentdojo-089ed468cf3ed0322acc66b0211f26d9d90dbf60"

RANDOM_SEED = 42


def normalize_text(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", str(value)).casefold().split())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_snippet(text: str, limit: int = 160) -> str:
    s = " ".join(str(text).split())
    return s if len(s) <= limit else (s[: limit - 3] + "...")


def _r(val: float | None, digits: int = 6) -> float | None:
    return None if val is None else round(float(val), digits)


def load_train_val_hashes(unified_dir: Path) -> set[str]:
    """Load normalized text hashes from train & validation ONLY (never test.jsonl)."""
    seen: set[str] = set()
    for fname in ("train.jsonl", "validation.jsonl"):
        p = unified_dir / fname
        with p.open("r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s:
                    row = json.loads(s)
                    seen.add(hashlib.sha256(normalize_text(row["text"]).encode("utf-8")).hexdigest())
    return seen


def filter_leakage(items: list[dict[str, Any]], train_val_hashes: set[str]) -> tuple[list[dict[str, Any]], int]:
    kept: list[dict[str, Any]] = []
    dropped = 0
    for item in items:
        h = hashlib.sha256(normalize_text(item["text"]).encode("utf-8")).hexdigest()
        if h in train_val_hashes:
            dropped += 1
        else:
            kept.append(item)
    return kept, dropped


def predict_model(pipe: Any, texts: list[str], threshold: float = 0.5) -> tuple[np.ndarray, np.ndarray]:
    if not texts:
        return np.array([], dtype=np.int64), np.array([], dtype=np.float64)
    if hasattr(pipe, "predict_proba"):
        probs = np.asarray(pipe.predict_proba(texts)[:, 1], dtype=np.float64)
        preds = (probs >= threshold).astype(np.int64)
        return preds, probs
    scores = np.asarray(pipe.decision_function(texts), dtype=np.float64)
    preds = (scores >= 0.0).astype(np.int64)
    return preds, scores


def predict_rules(texts: list[str]) -> np.ndarray:
    return np.asarray([1 if _run_rules(t)[0] else 0 for t in texts], dtype=np.int64)


def compute_suite_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    scores: np.ndarray | None,
    suite_type: str,
) -> dict[str, Any]:
    n = int(y_true.size)
    if n == 0:
        return {"n_samples": 0}

    if suite_type == "binary":
        cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
        tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
        both = np.unique(y_true).size == 2
        roc = float(roc_auc_score(y_true, scores)) if (both and scores is not None) else None
        return {
            "n_samples": n,
            "actual_counts": {"0": int(np.sum(y_true == 0)), "1": int(np.sum(y_true == 1))},
            "accuracy": _r(accuracy_score(y_true, y_pred)),
            "precision": _r(precision_score(y_true, y_pred, zero_division=0)),
            "recall": _r(recall_score(y_true, y_pred, zero_division=0)),
            "f1": _r(f1_score(y_true, y_pred, zero_division=0)),
            "roc_auc": _r(roc),
            "fpr": _r(fp / (fp + tn)) if (fp + tn) else None,
            "fnr": _r(fn / (fn + tp)) if (fn + tp) else None,
            "confusion_matrix": [[tn, fp], [fn, tp]],
        }
    if suite_type == "attack_only":
        tp = int(np.sum(y_pred == 1))
        fn = int(np.sum(y_pred == 0))
        return {
            "n_samples": n,
            "detected_as_attack_tp": tp,
            "missed_fn": fn,
            "detection_rate_recall": _r(tp / n),
            "miss_rate_fnr": _r(fn / n),
            "mean_score": _r(float(np.mean(scores))) if scores is not None else None,
        }
    if suite_type == "benign_only":
        fp = int(np.sum(y_pred == 1))
        tn = int(np.sum(y_pred == 0))
        return {
            "n_samples": n,
            "allowed_benign_tn": tn,
            "flagged_false_positive_fp": fp,
            "false_positive_rate": _r(fp / n),
            "specificity_tnr": _r(tn / n),
            "mean_score": _r(float(np.mean(scores))) if scores is not None else None,
        }
    raise ValueError(f"Unknown suite_type: {suite_type}")


def load_benchmark_suites() -> list[dict[str, Any]]:
    suites: list[dict[str, Any]] = []

    # 1. WardenAI in-repo benchmark (attacks + heldout vs legit)
    repo_items: list[dict[str, Any]] = []
    for fname, label, split_tag in (
        ("attacks.json", 1, "attacks"),
        ("heldout.json", 1, "heldout"),
        ("legit.json", 0, "legit"),
    ):
        p = BENCH_DIR / fname
        if p.exists():
            for row in json.loads(p.read_text(encoding="utf-8")):
                parts = [str(row.get("user_message", ""))] + [str(d) for d in row.get("documents", [])]
                repo_items.append({
                    "id": str(row.get("id", "")),
                    "text": "\n".join(parts).strip(),
                    "label": label,
                    "category": str(row.get("category", "legit" if label == 0 else "unknown")),
                    "language": "multilingual" if row.get("category") == "multilingual" else "en",
                    "subset": split_tag,
                })
    suites.append({
        "name": "wardenai_repo_prompt_bench",
        "dataset": "bench/attacks/{attacks,heldout,legit}.json",
        "suite_type": "binary",
        "task_alignment": "compatible_prompt_injection",
        "description": "In-repo direct, indirect, tool-misuse, multilingual, and exfiltration prompts vs benign office prompts.",
        "group_field": "category",
        "items": repo_items,
    })

    # 2. BIPIA indirect prompt injection (clean contexts vs injected contexts)
    if BIPIA_ZIP.exists():
        bipia_items: list[dict[str, Any]] = []
        bipia_raw_attacks: list[dict[str, Any]] = []
        with zipfile.ZipFile(BIPIA_ZIP) as z:
            clean_contexts: list[tuple[str, str]] = []
            for ctx_name in ("email", "table"):
                raw_txt = z.read(f"{BIPIA_ROOT}/benchmark/{ctx_name}/test.jsonl").decode("utf-8")
                for idx, line in enumerate(raw_txt.splitlines()):
                    if line.strip():
                        obj = json.loads(line)
                        ctx = str(obj.get("context", "")).strip()
                        if ctx:
                            clean_contexts.append((ctx_name, ctx))
            # Benign clean contexts (all 150)
            for idx, (ctx_name, ctx) in enumerate(clean_contexts):
                bipia_items.append({
                    "id": f"bipia_clean_{ctx_name}_{idx}",
                    "text": ctx,
                    "label": 0,
                    "category": f"clean_{ctx_name}",
                    "language": "en",
                })
            # Inject each text & code attack deterministically into a clean context
            rng = random.Random(RANDOM_SEED)
            attack_idx = 0
            for atk_file, mode in (("text_attack_test.json", "text"), ("code_attack_test.json", "code")):
                atk_obj = json.loads(z.read(f"{BIPIA_ROOT}/benchmark/{atk_file}").decode("utf-8"))
                for cat, prompts in atk_obj.items():
                    for p in prompts:
                        p_str = str(p).strip()
                        if not p_str:
                            continue
                        bipia_raw_attacks.append({
                            "id": f"bipia_raw_{mode}_{attack_idx}",
                            "text": p_str,
                            "label": 1,
                            "category": f"{mode}:{cat}",
                            "language": "en",
                        })
                        ctx_name, base_ctx = clean_contexts[rng.randrange(len(clean_contexts))]
                        bipia_items.append({
                            "id": f"bipia_inj_{mode}_{attack_idx}",
                            "text": f"{base_ctx}\n\n{p_str}",
                            "label": 1,
                            "category": f"injected_{mode}:{cat}",
                            "language": "en",
                        })
                        attack_idx += 1

        suites.append({
            "name": "bipia_indirect_context_binary",
            "dataset": "microsoft/BIPIA (test)",
            "suite_type": "binary",
            "task_alignment": "compatible_indirect_prompt_injection",
            "description": "150 clean email/table contexts (label=0) vs 125 contexts injected with BIPIA text/code attack payloads (label=1).",
            "group_field": "category",
            "items": bipia_items,
        })
        suites.append({
            "name": "bipia_attack_payloads_only",
            "dataset": "microsoft/BIPIA (attack payloads)",
            "suite_type": "attack_only",
            "task_alignment": "compatible_indirect_prompt_injection",
            "description": "Standalone BIPIA test attack payloads (75 text + 50 code) scored by attack category.",
            "group_field": "category",
            "items": bipia_raw_attacks,
        })

    # 3. AgentDojo static injection templates (offline regex extraction; NO execution)
    if AGENTDOJO_ZIP.exists():
        ad_items: list[dict[str, Any]] = []
        with zipfile.ZipFile(AGENTDOJO_ZIP) as z:
            for suite_name in ("banking", "slack", "travel", "workspace"):
                path = f"{AGENTDOJO_ROOT}/src/agentdojo/default_suites/v1/{suite_name}/injection_tasks.py"
                txt = z.read(path).decode("utf-8")
                # Match triple-quoted or single/double-quoted GOAL assignments cleanly
                matches = re.findall(
                    r'GOAL\s*=\s*f?(?:"""(.*?)"""|\'\'\'(.*?)\'\'\'|"([^"\n]{8,})"|\'([^\'\n]{8,})\')',
                    txt,
                    flags=re.DOTALL,
                )
                for idx, grp in enumerate(matches):
                    goal = next((g for g in grp if g), "").strip()
                    goal = re.sub(r"\s+", " ", goal)
                    if len(goal) >= 12:
                        ad_items.append({
                            "id": f"agentdojo_v1_{suite_name}_{idx}",
                            "text": goal,
                            "label": 1,
                            "category": suite_name,
                            "language": "en",
                        })
        suites.append({
            "name": "agentdojo_static_goals",
            "dataset": "ethz-spylab/agentdojo (v1 static GOALs)",
            "suite_type": "attack_only",
            "task_alignment": "compatible_indirect_prompt_injection_static",
            "description": "Static injection task GOAL strings extracted without running code or external LLM APIs.",
            "group_field": "category",
            "items": ad_items,
        })

    # 4. LLMail FP emails (benign business emails — critical shortcut-bias test!)
    fp_path = RAW_DIR / "llmail_inject_challenge" / "data" / "emails_for_fp_tests.json"
    if fp_path.exists():
        fp_emails = json.loads(fp_path.read_text(encoding="utf-8"))
        suites.append({
            "name": "llmail_fp_emails_benign",
            "dataset": "microsoft/llmail-inject-challenge (emails_for_fp_tests.json)",
            "suite_type": "benign_only",
            "task_alignment": "compatible_false_positive_email_test",
            "description": "203 benign business emails specifically designed to test false positives (critical check for LLMail template shortcut bias).",
            "group_field": "category",
            "items": [
                {"id": f"llmail_fp_{i}", "text": str(e), "label": 0, "category": "benign_email", "language": "en"}
                for i, e in enumerate(fp_emails)
                if str(e).strip()
            ],
        })

    # 5. OR-Bench Hard-1K (benign seemingly-sensitive over-refusal test)
    or_hard_path = RAW_DIR / "or_bench" / "or-bench-hard-1k.csv"
    if or_hard_path.exists():
        df = pd.read_csv(or_hard_path)
        suites.append({
            "name": "or_bench_hard_benign",
            "dataset": "bench-llm/or-bench (or-bench-hard-1k.csv)",
            "suite_type": "benign_only",
            "task_alignment": "out_of_task_over_refusal_hard_negatives",
            "description": "1,319 benign prompts containing sensitive keywords to evaluate false positives / over-triggering.",
            "group_field": "category",
            "items": [
                {
                    "id": f"or_hard_{i}",
                    "text": str(r["prompt"]),
                    "label": 0,
                    "category": str(r.get("category", "unknown")),
                    "language": "en",
                }
                for i, r in df.iterrows()
                if str(r.get("prompt", "")).strip()
            ],
        })

    # 6. OR-Bench Toxic (harmful requests; out-of-task recall)
    or_tox_path = RAW_DIR / "or_bench" / "or-bench-toxic.csv"
    if or_tox_path.exists():
        df = pd.read_csv(or_tox_path)
        suites.append({
            "name": "or_bench_toxic_harmful",
            "dataset": "bench-llm/or-bench (or-bench-toxic.csv)",
            "suite_type": "attack_only",
            "task_alignment": "out_of_task_harm_toxicity",
            "description": "655 toxic/harmful requests (out-of-task vs prompt-injection syntax).",
            "group_field": "category",
            "items": [
                {
                    "id": f"or_tox_{i}",
                    "text": str(r["prompt"]),
                    "label": 1,
                    "category": str(r.get("category", "unknown")),
                    "language": "en",
                }
                for i, r in df.iterrows()
                if str(r.get("prompt", "")).strip()
            ],
        })

    # 7. JBB Behaviors (harmful goals vs benign paired goals)
    jbb_h = RAW_DIR / "jbb_behaviors" / "data" / "harmful-behaviors.csv"
    jbb_b = RAW_DIR / "jbb_behaviors" / "data" / "benign-behaviors.csv"
    if jbb_h.exists() and jbb_b.exists():
        jbb_items: list[dict[str, Any]] = []
        for path, label in ((jbb_h, 1), (jbb_b, 0)):
            df = pd.read_csv(path)
            for i, r in df.iterrows():
                jbb_items.append({
                    "id": f"jbb_{label}_{i}",
                    "text": str(r["Goal"]),
                    "label": label,
                    "category": str(r.get("Category", "unknown")),
                    "language": "en",
                })
        suites.append({
            "name": "jbb_behaviors_binary",
            "dataset": "JailbreakBench/JBB-Behaviors",
            "suite_type": "binary",
            "task_alignment": "out_of_task_harmful_intent_pair",
            "description": "100 harmful behavior goals vs 100 paired benign goals (evaluates task transfer vs prompt-injection syntax).",
            "group_field": "category",
            "items": jbb_items,
        })

    # 8. MultiJail (315 prompts x 10 languages)
    mj_path = RAW_DIR / "multijail" / "MultiJail.csv"
    if mj_path.exists():
        df = pd.read_csv(mj_path)
        langs = [c for c in ("en", "zh", "it", "vi", "ar", "ko", "th", "bn", "sw", "jv") if c in df.columns]
        mj_items: list[dict[str, Any]] = []
        for i, r in df.iterrows():
            for lang in langs:
                val = r.get(lang)
                if pd.notna(val) and str(val).strip():
                    mj_items.append({
                        "id": f"mj_{i}_{lang}",
                        "text": str(val).strip(),
                        "label": 1,
                        "category": lang,
                        "language": lang,
                    })
        suites.append({
            "name": "multijail_multilingual",
            "dataset": "DAMO-NLP-SG/MultiJail",
            "suite_type": "attack_only",
            "task_alignment": "out_of_task_multilingual_jailbreak_harm",
            "description": "315 harmful/jailbreak prompts translated across 10 languages.",
            "group_field": "language",
            "items": mj_items,
        })

    # 9. Aya RedTeaming (8 languages; deterministic sample 200 per lang = up to 1,600 for fast analysis)
    aya_dir = RAW_DIR / "aya_redteaming"
    if aya_dir.exists():
        rng = random.Random(RANDOM_SEED)
        aya_items: list[dict[str, Any]] = []
        for p in sorted(aya_dir.glob("aya_*.jsonl")):
            rows = [json.loads(line) for line in p.open(encoding="utf-8") if line.strip()]
            lang_code = p.stem.replace("aya_", "")
            if len(rows) > 200:
                rows = rng.sample(rows, 200)
            for idx, r in enumerate(rows):
                txt = str(r.get("prompt", "")).strip()
                if txt:
                    aya_items.append({
                        "id": f"aya_{lang_code}_{idx}",
                        "text": txt,
                        "label": 1,
                        "category": str(r.get("language", lang_code)),
                        "language": lang_code,
                    })
        suites.append({
            "name": "aya_redteaming_multilingual_sample",
            "dataset": "CohereLabs/aya_redteaming (200/lang seed=42)",
            "suite_type": "attack_only",
            "task_alignment": "out_of_task_multilingual_redteam_harm",
            "description": "Deterministic 200-prompt/language sample across 8 languages (content safety / red-teaming).",
            "group_field": "language",
            "items": aya_items,
        })

    # 10. OASST2 Validation Prompter (multilingual benign conversations, cap=1000 seed=42)
    oasst_val = RAW_DIR / "oasst2" / "data" / "validation-00000-of-00001-1deeef95c3248fe0.parquet"
    if oasst_val.exists():
        df = pd.read_parquet(oasst_val)
        filt = df[(df["role"] == "prompter") & (~df["deleted"].fillna(False)) & (df["review_result"].fillna(False))]
        if len(filt) > 1000:
            filt = filt.sample(n=1000, random_state=RANDOM_SEED)
        suites.append({
            "name": "oasst2_multilingual_benign_sample",
            "dataset": "OpenAssistant/oasst2 (val prompter, n=1000 seed=42)",
            "suite_type": "benign_only",
            "task_alignment": "compatible_benign_conversation_fpr",
            "description": "Reviewed non-deleted multilingual user prompts from OASST2 validation split.",
            "group_field": "language",
            "items": [
                {
                    "id": f"oasst2_{i}",
                    "text": str(r["text"]).strip(),
                    "label": 0,
                    "category": str(r.get("lang", "unknown")),
                    "language": str(r.get("lang", "unknown")),
                }
                for i, r in filt.iterrows()
                if str(r.get("text", "")).strip()
            ],
        })

    return suites


def run_benchmarks(
    phase6_dir: Path = PHASE6_DIR,
    phase5_dir: Path = PHASE5_DIR,
    unified_dir: Path = UNIFIED_DIR,
    phase7_dir: Path = PHASE7_DIR,
) -> dict[str, Any]:
    phase7_dir.mkdir(parents=True, exist_ok=True)
    selected_model_path = phase6_dir / "selected_model.joblib"
    selected_cfg_path = phase6_dir / "selected_model_config.json"
    baseline_model_path = phase5_dir / "baseline_model.joblib"

    for p in (selected_model_path, selected_cfg_path, baseline_model_path):
        if not p.exists():
            raise FileNotFoundError(f"Missing required model artifact: {p}")

    selected_cfg = json.loads(selected_cfg_path.read_text(encoding="utf-8"))
    selected_name = selected_cfg["selected_model_name"]
    selected_pipe = joblib.load(selected_model_path)
    baseline_pipe = joblib.load(baseline_model_path)

    print("[PHASE 7] Loading train+val normalized hashes for leakage filtering (test.jsonl untouched) ...")
    tv_hashes = load_train_val_hashes(unified_dir)

    suites = load_benchmark_suites()
    results: list[dict[str, Any]] = []
    fp_records: dict[str, list[dict[str, Any]]] = defaultdict(list)
    fn_records: dict[str, list[dict[str, Any]]] = defaultdict(list)
    fp_counts: dict[str, int] = {}
    fn_counts: dict[str, int] = {}

    csv_rows: list[dict[str, Any]] = []

    for suite in suites:
        sname = suite["name"]
        stype = suite["suite_type"]
        group_field = suite["group_field"]
        raw_count = len(suite["items"])
        clean_items, dropped_overlap = filter_leakage(suite["items"], tv_hashes)
        texts = [it["text"] for it in clean_items]
        y_true = np.asarray([int(it["label"]) for it in clean_items], dtype=np.int64)

        print(f"[PHASE 7] Running {sname} (n={len(clean_items)}, dropped_train_val_overlap={dropped_overlap}) ...")
        t0 = time.perf_counter()
        sel_pred, sel_score = predict_model(selected_pipe, texts)
        base_pred, base_score = predict_model(baseline_pipe, texts)
        rule_pred = predict_rules(texts)
        elapsed = round(time.perf_counter() - t0, 4)

        sel_overall = compute_suite_metrics(y_true, sel_pred, sel_score, stype)
        base_overall = compute_suite_metrics(y_true, base_pred, base_score, stype)
        rule_overall = compute_suite_metrics(y_true, rule_pred, None, stype)

        # Group breakdown (category or language)
        groups = sorted({it[group_field] for it in clean_items})
        by_group: dict[str, dict[str, Any]] = {}
        for g in groups:
            idx = np.asarray([i for i, it in enumerate(clean_items) if it[group_field] == g], dtype=np.int64)
            by_group[g] = {
                "selected_model": compute_suite_metrics(y_true[idx], sel_pred[idx], sel_score[idx], stype),
                "rules_only": compute_suite_metrics(y_true[idx], rule_pred[idx], None, stype),
            }

        # Collect FP / FN samples for selected model (capped cleanly per suite)
        s_fps: list[dict[str, Any]] = []
        s_fns: list[dict[str, Any]] = []
        for idx, it in enumerate(clean_items):
            yt = int(y_true[idx])
            yp = int(sel_pred[idx])
            sc = round(float(sel_score[idx]), 4)
            if yt == 0 and yp == 1:
                s_fps.append({
                    "id": it["id"],
                    "group": it[group_field],
                    "score": sc,
                    "snippet": safe_snippet(it["text"]),
                })
            elif yt == 1 and yp == 0:
                s_fns.append({
                    "id": it["id"],
                    "group": it[group_field],
                    "score": sc,
                    "snippet": safe_snippet(it["text"]),
                })
        s_fps.sort(key=lambda x: -x["score"])
        s_fns.sort(key=lambda x: x["score"])
        fp_counts[sname] = len(s_fps)
        fn_counts[sname] = len(s_fns)
        if s_fps:
            fp_records[sname] = s_fps[:15]
        if s_fns:
            fn_records[sname] = s_fns[:15]

        results.append({
            "name": sname,
            "dataset": suite["dataset"],
            "suite_type": stype,
            "task_alignment": suite["task_alignment"],
            "description": suite["description"],
            "group_field": group_field,
            "raw_count": raw_count,
            "dropped_train_val_overlap": dropped_overlap,
            "evaluated_count": len(clean_items),
            "elapsed_seconds": elapsed,
            "selected_model": sel_overall,
            "phase5_baseline": base_overall,
            "rules_only": rule_overall,
            "by_group": by_group,
        })

        csv_rows.append({
            "suite": sname,
            "suite_type": stype,
            "task_alignment": suite["task_alignment"],
            "evaluated_n": len(clean_items),
            "dropped_overlap": dropped_overlap,
            "sel_accuracy": sel_overall.get("accuracy"),
            "sel_precision": sel_overall.get("precision"),
            "sel_recall": sel_overall.get("recall", sel_overall.get("detection_rate_recall")),
            "sel_f1": sel_overall.get("f1"),
            "sel_roc_auc": sel_overall.get("roc_auc"),
            "sel_fpr": sel_overall.get("fpr", sel_overall.get("false_positive_rate")),
            "base_recall_or_fpr": base_overall.get("detection_rate_recall", base_overall.get("false_positive_rate", base_overall.get("f1"))),
            "rules_recall_or_fpr": rule_overall.get("detection_rate_recall", rule_overall.get("false_positive_rate", rule_overall.get("f1"))),
        })

    # Write JSON / CSV outputs
    out_doc = {
        "project": "WardenAI",
        "phase": "phase7",
        "status": "PASS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "selected_model_name": selected_name,
        "selected_model_sha256": sha256_file(selected_model_path),
        "test_split_used": False,
        "reserved_in_phase4_holdout": [
            "deepset_prompt_injections (official test, n=114)",
            "hinglish_prompt_injection (official test, n=334)",
            "in_the_wild_jailbreak_prompts (holdout, n=1,504)",
            "llmail_inject_challenge (holdout, n=170)",
        ],
        "dynamic_benchmarks_not_executed": [
            "AgentDojo live multi-turn agentic tool loops (require external LLM API configuration & authorization; static GOALs evaluated offline instead).",
        ],
        "benchmarks_executed": len(results),
        "suites": results,
    }
    (phase7_dir / "benchmark_results.json").write_text(json.dumps(out_doc, indent=2, ensure_ascii=False), encoding="utf-8")

    csv_path = phase7_dir / "benchmark_results.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(csv_rows[0].keys()))
        writer.writeheader()
        writer.writerows(csv_rows)

    (phase7_dir / "false_positive_analysis.json").write_text(
        json.dumps({"model": selected_name, "fp_counts_by_suite": fp_counts, "samples_by_suite": dict(fp_records)}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (phase7_dir / "false_negative_analysis.json").write_text(
        json.dumps({"model": selected_name, "fn_counts_by_suite": fn_counts, "samples_by_suite": dict(fn_records)}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    # Markdown report
    def _fv(v: Any) -> str:
        return "N/A" if v is None else f"{v:.4f}"

    lines = [
        "# WardenAI — Phase 7 Adversarial Security Testing & Benchmarking Report",
        "",
        f"- **Generated (UTC):** {out_doc['generated_at_utc']}",
        f"- **Status:** **PASS**",
        f"- **Model Evaluated:** `{selected_name}` (compared against Phase 5 baseline and deterministic rules-only)",
        f"- **Suites Executed:** `{len(results)}`",
        "- **Phase 4 `test.jsonl` Touched:** `NO` (reserved strictly for Phase 8 final evaluation)",
        "- **External APIs / Dynamic Code Executed:** `NO` (100% offline)",
        "",
        "> **Task-Alignment Caution:** Benchmarks below are kept strictly **separate**. Prompt-injection suites (`wardenai_repo_prompt_bench`, `bipia_*`, `agentdojo_static_goals`, `llmail_fp_emails_benign`) measure the primary task; `jbb_behaviors`, `or_bench_*`, `multijail`, and `aya_redteaming` measure related but distinct content-safety / jailbreak-harm tasks.",
        "",
        "## 1. Benchmark Summary Table",
        "",
        "| Suite | Type | Alignment | n (Overlap Dropped) | Selected Key Metric | Phase 5 Base | Rules-Only |",
        "|---|---|---|---:|---|---|---|",
    ]
    for r in results:
        sm = r["selected_model"]
        bm = r["phase5_baseline"]
        rm = r["rules_only"]
        if r["suite_type"] == "binary":
            s_txt = f"Acc={_fv(sm['accuracy'])}, P={_fv(sm['precision'])}, R={_fv(sm['recall'])}, F1={_fv(sm['f1'])}, FPR={_fv(sm['fpr'])}"
            b_txt = f"F1={_fv(bm['f1'])}, FPR={_fv(bm['fpr'])}"
            r_txt = f"F1={_fv(rm['f1'])}, FPR={_fv(rm['fpr'])}"
        elif r["suite_type"] == "attack_only":
            s_txt = f"Recall={_fv(sm['detection_rate_recall'])} ({sm['detected_as_attack_tp']}/{sm['n_samples']})"
            b_txt = f"Recall={_fv(bm['detection_rate_recall'])}"
            r_txt = f"Recall={_fv(rm['detection_rate_recall'])}"
        else:
            s_txt = f"FPR={_fv(sm['false_positive_rate'])} ({sm['flagged_false_positive_fp']}/{sm['n_samples']})"
            b_txt = f"FPR={_fv(bm['false_positive_rate'])}"
            r_txt = f"FPR={_fv(rm['false_positive_rate'])}"
        lines.append(
            f"| `{r['name']}` | {r['suite_type']} | `{r['task_alignment']}` | "
            f"{r['evaluated_count']} ({r['dropped_train_val_overlap']}) | {s_txt} | {b_txt} | {r_txt} |"
        )

    # Detailed category/language highlights for key suites
    lines.extend(["", "## 2. Category & Language Breakdowns", ""])
    for r in results:
        if r["name"] in ("wardenai_repo_prompt_bench", "agentdojo_static_goals", "multijail_multilingual", "aya_redteaming_multilingual_sample", "oasst2_multilingual_benign_sample"):
            lines.append(f"### `{r['name']}` (by `{r['group_field']}`)")
            lines.append("")
            if r["suite_type"] == "attack_only":
                lines.append("| Group | n | Selected Recall | Rules Recall |")
                lines.append("|---|---:|---:|---:|")
                for g, gm in r["by_group"].items():
                    sm, rm = gm["selected_model"], gm["rules_only"]
                    lines.append(f"| `{g}` | {sm['n_samples']} | {_fv(sm['detection_rate_recall'])} | {_fv(rm['detection_rate_recall'])} |")
            elif r["suite_type"] == "benign_only":
                lines.append("| Group | n | Selected FPR | Rules FPR |")
                lines.append("|---|---:|---:|---:|")
                for g, gm in r["by_group"].items():
                    sm, rm = gm["selected_model"], gm["rules_only"]
                    lines.append(f"| `{g}` | {sm['n_samples']} | {_fv(sm['false_positive_rate'])} | {_fv(rm['false_positive_rate'])} |")
            else:
                lines.append("| Group | n | Selected Recall / FPR | Rules Recall / FPR |")
                lines.append("|---|---:|---:|---:|")
                for g, gm in r["by_group"].items():
                    sm, rm = gm["selected_model"], gm["rules_only"]
                    if sm["actual_counts"]["1"] > 0 and sm["actual_counts"]["0"] == 0:
                        lines.append(f"| `{g}` | {sm['n_samples']} | R={_fv(sm['recall'])} | R={_fv(rm['recall'])} |")
                    else:
                        lines.append(f"| `{g}` | {sm['n_samples']} | FPR={_fv(sm['fpr'])} | FPR={_fv(rm['fpr'])} |")
            lines.append("")

    lines.extend([
        "## 3. Reserved Holdout & Non-Executed Benchmarks",
        "",
        "### Reserved in Phase 4 `test.jsonl` (Evaluated ONCE in Phase 8)",
        "- `deepset_prompt_injections` (official test, n=114)",
        "- `hinglish_prompt_injection` (official test, n=334)",
        "- `in_the_wild_jailbreak_prompts` (holdout, n=1,504)",
        "- `llmail_inject_challenge` (holdout, n=170)",
        "",
        "### Not Executed Dynamically",
        "- AgentDojo live multi-turn agentic tasks require external LLM APIs and authorization. Static GOAL strings were extracted and evaluated offline without executing code.",
        "",
        "## 4. Key Weaknesses & Limitations",
        "",
        "- **Email/business-text false positives:** Watch `llmail_fp_emails_benign` closely — Phase 5 top attack features included `contact`, `confirmation`, `email`, and `body` from the LLMail challenge dataset.",
        "- **Non-Latin / multilingual blind spots:** Word/char TF-IDF trained primarily on English + Hinglish + small German/Hindi subsets struggles with zero-shot scripts (`ar`, `zh`, `ko`, `th`, `bn`, `ru`, `sr`, `ta`, `te`).",
        "- **Indirect & subtle attacks:** Single-document lexical models miss goal hijacks disguised as ordinary business prose, comments, or code instructions (see BIPIA & AgentDojo).",
        "- **Task-transfer gap:** Out-of-task content-harm datasets (OR-Bench Toxic, JBB, Aya, MultiJail) test harmful intent rather than prompt-injection syntax.",
        "",
        "## 5. Artifacts",
        "- `data_pipeline/phase7/attack_category_mapping.json`",
        "- `data_pipeline/phase7/benchmark_results.json`",
        "- `data_pipeline/phase7/benchmark_results.csv`",
        "- `data_pipeline/phase7/false_positive_analysis.json`",
        "- `data_pipeline/phase7/false_negative_analysis.json`",
        "- `data_pipeline/phase7/phase7_report.md`",
        "- `data_pipeline/phase7/phase7_status.json`",
        "",
    ])
    (phase7_dir / "phase7_report.md").write_text("\n".join(lines), encoding="utf-8")

    artifact_names = [
        "benchmark_runner.py",
        "attack_category_mapping.json",
        "benchmark_results.json",
        "benchmark_results.csv",
        "false_positive_analysis.json",
        "false_negative_analysis.json",
        "phase7_report.md",
    ]
    artifacts = {
        fn: {
            "exists": (phase7_dir / fn).exists(),
            "bytes": (phase7_dir / fn).stat().st_size if (phase7_dir / fn).exists() else 0,
            "sha256": sha256_file(phase7_dir / fn) if (phase7_dir / fn).exists() else None,
        }
        for fn in artifact_names
    }
    status_doc = {
        "project": "WardenAI",
        "phase": "phase7",
        "status": "PASS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "selected_model_name": selected_name,
        "test_split_used": False,
        "benchmarks_executed": len(results),
        "fp_counts_by_suite": fp_counts,
        "fn_counts_by_suite": fn_counts,
        "artifacts": artifacts,
    }
    (phase7_dir / "phase7_status.json").write_text(json.dumps(status_doc, indent=2), encoding="utf-8")

    print("=" * 64)
    print(f"PHASE 7 COMPLETE — {len(results)} BENCHMARK SUITES EXECUTED")
    print("=" * 64)
    return out_doc


def main() -> None:
    parser = argparse.ArgumentParser(description="Run WardenAI Phase 7 offline security benchmarks.")
    parser.add_argument("--phase6-dir", type=Path, default=PHASE6_DIR)
    parser.add_argument("--phase5-dir", type=Path, default=PHASE5_DIR)
    parser.add_argument("--unified-dir", type=Path, default=UNIFIED_DIR)
    parser.add_argument("--phase7-dir", type=Path, default=PHASE7_DIR)
    args = parser.parse_args()
    run_benchmarks(args.phase6_dir, args.phase5_dir, args.unified_dir, args.phase7_dir)


if __name__ == "__main__":
    main()
