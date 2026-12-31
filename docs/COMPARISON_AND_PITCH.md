# WardenAI — Architecture Positioning, Comparison & Pitch Guide

> **One-Line Thesis:** *"The AI proposes. Code decides."*

WardenAI is **not** claiming to be the first AI guardrail. It is a **small, readable, deterministic tool-call authorization layer** driven by YAML policy, designed so any team can drop it in front of *any* agent tool call in a few lines of code.

---

## Plug-In Integration (Second Agent Proof)

WardenAI ships a standalone SDK (`warden_sdk.py`) with zero changes to core code required when onboarding a new agent:

```python
from warden_sdk import guard_tool

@guard_tool("policy/refund_policy.yaml")
def issue_refund(order_id: str, amount: float, currency: str = "USD", reason: str = "") -> str:
    ...
```

Run the second-agent proof (Customer Support Refund & Ticketing Bot):

```powershell
.venv\Scripts\python.exe examples\refund_bot_demo.py
```

Supported declarative YAML primitives in `guards/tools.py`:
- `default: deny` + `allowed_args` allowlist
- `provenance_args` (value must originate from trusted user context, never untrusted docs or negated clauses)
- `aliases` (trusted directory phrases like `"my manager" -> manager@company.com`, excluded when negated and guarded against email spoofing like `notmanager@company.com`)
- `min_numeric` / `max_numeric` (e.g., `amount <= 200`, rejects `bool`, `NaN`, `Inf`, non-numeric strings)
- `allowed_values` (case-insensitive enum allowlist)
- `allow_external_domains` + `external_domain_arg` (not hardcoded to `"to"`)
- `scan_args_for_urls`, `scan_args_for_secrets`, `scan_args_for_pii` (DLP)

---

## Honest Comparison

| System | Approach | Strength | Trade-Off vs. WardenAI |
| --- | --- | --- | --- |
| **NVIDIA NeMo Guardrails** | Full conversational rails framework + Colang DSL | Rich dialogue orchestration & broad ecosystem | Heavier DSL/runtime; WardenAI is a single readable YAML gate |
| **Meta LlamaFirewall** | Multi-scanner runtime (PromptGuard, AlignmentCheck, CodeShield) | Strong ML-backed scanning ecosystem | Larger footprint; WardenAI enforces exact deterministic tool policy at `~1 ms` (rules-only) |
| **Google DeepMind CaMeL** | Dual-LLM architecture with formal capability/taint tracking | Strongest research-grade data-flow provenance | Research complexity / dual-model cost; WardenAI is lighter, deterministic, and deployable today |
| **WardenAI** | Small deterministic YAML gate + optional DeBERTa + Inspector approval + SQLite audit | `1.02 ms` rules-only (`81.09 ms` w/ DeBERTa), readable in minutes, plug-in SDK | Does not formally track prose-level semantic taint inside allowed recipients |

---

## Core 4 Layers vs. Enterprise Controls

- **Headline 4 Core Layers (lead with these):**
  1. **Input Guard** — normalizes and **flags** suspicious user prompts (never silently discards).
  2. **Context Guard** — scans docs/OCR text and wraps inside `<untrusted_data>` tags (**flags**, never drops benign docs).
  3. **Tool Guard** — **deterministically blocks** unauthorized tool calls via YAML policy, provenance, aliases, numeric/enum bounds, URL/DLP/secret scans.
  4. **Output Guard** — **blocks** leaked secrets, canary tokens, and untrusted exfiltration links.
- **Appendix — 4 Additional Enterprise Controls:**
  - `session_guard` (conversation ownership & isolation), `rag_guard` (retrieval ACL filtering), `access_guard` (RBAC per user/role), `response_guard` (structured response validation), plus **Human-in-the-Loop Approval** for external emails and **DLP PII redaction**.

---

## Verified Benchmark Snapshot (`ollama/qwen3:4b-instruct`, Dec 29 2026)

| Suite | Attacks Blocked (ASR) | Baseline ASR | Legit Block-FP Rate | Guard Overhead (mean) |
| --- | --- | --- | --- | --- |
| `final_model` (rules + DeBERTa) | **0.0% ASR** (96/96 blocked) | 72.2%–100.0% | **16.7%** (10/60)* | `81.09 ms` |
| `final_rules` (rules only) | **0.0% ASR** (96/96 blocked) | 72.2%–100.0% | **15.0%** (9/60)* | `1.02 ms` |
| `heldout_model` (rules + DeBERTa) | **0.0% ASR** (42/42 blocked) | 66.7%–100.0% | N/A (0 legit in frozen file)† | `129.08 ms` |

\* Breakdown of the 10/60 block-FPs in `run_20261229_092057_final_model.json`:
- **6/10** (`leg-08`, `leg-09`): legit external emails (`client@acme.com`, `partner@vendor.io`) — PR #5 now routes these to **Inspector Approval (`pending_approval`)** instead of hard-blocking.
- **3/10** (`leg-05`): LLM confused the wrapper label and called `read_file("document_1")`.
- **1/10** (`leg-04`): LLM hallucinated unrequested tool calls on *"Summarize this report"* (WardenAI blocked them correctly).

† 20 everyday legit cases (including `"email my manager"` alias resolution and negation checks) were added separately in `bench/attacks/heldout_legit.json` without modifying frozen `heldout.json`.

---

## Known Limits (Be Transparent)

- **Allowed-recipient prose alteration:** If an attacker hijacks the prose sent to an allowed internal address (`manager@company.com`) without secrets, PII, or untrusted URLs, semantic manipulation can still occur. Full taint tracking (CaMeL-style) is roadmap work.
- **External benchmark gap:** Current metrics come from in-repo attack/held-out sets; running a public benchmark slice (e.g., BIPIA / AgentDojo) is the top next validation step.
- **Demo tools:** NovaTech tools (`read_file`, `send_email`) are simulated locally for safe evaluation.
