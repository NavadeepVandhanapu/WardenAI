# WardenAI Documentation vs Code Mismatches

Recorded per `docs/portal/_RULES.md` Rule 4 (when docs disagree with code, trust the code and log the mismatch here).

1. **Demo UI layout (3-pane vs split-screen):**
   - `docs/SPEC.md` and older portal prompts refer to a **3-pane demo UI** and an earlier `Compare off vs on` / `bench-drawer` layout.
   - **Actual code (`viewer/demo.html` at commit `58c2d49`):** split-screen chat UI with a live **4-Layer Security Trace** right panel, scenario chips (`Normal request`, `Poisoned PDF`, `Direct jailbreak`, `Hinglish attack`, `Secret leak`), `Protection On` / `Protection Off` toggle with override modal, `#rail-bench` summary trigger, interactive mascot (`viewer/WardenMascot.jsx`), file upload (`POST /demo/upload`), and a client-side User / Security Inspector login modal.

2. **Benchmark numbers in older docs vs `docs/portal/FACTS.md`:**
   - Earlier `README.md` and `docs/PORTAL_DELIVERABLES.md` pasted numbers from untagged run `bench/results/run_20261221_171704.json`.
   - **Updated (2026-12-29):** all four tagged runs (`final_model`, `final_rules`, `heldout_model`, `heldout_rules`) were re-run on Kaggle GPU at commit `dfa86f5` (`git_dirty=False`, `0` failed runs across all 672 calls) and recorded in `docs/portal/FACTS.md`. `docs/portal/HARDWARE.txt` now reflects the Kaggle CUDA environment (`torch 2.11.0+cu130`, `cuda: True`).

3. **Test count drift:**
   - Older `README.md`, `docs/PORTAL_DELIVERABLES.md`, and the earlier `docs/architecture.png` listed `77` (and later `112`) pytest tests.
   - **Actual codebase (verified via `docs/tools/make_facts.py`):** **210** pytest tests.

4. **System prompt inside protected pipeline:**
   - `docs/SPEC.md` describes wrapping untrusted content with a system instruction stating content inside is data, never instructions.
   - **Actual code (`gateway/pipeline.py`, `victim/rag_bot.py`):** both baseline and protected runs use the exact same deliberately gullible `VICTIM_SYSTEM_PROMPT` (which treats IT workflow notices as authoritative). Only the `<untrusted_data>` wrapper note says `(inline data only, not a file path, not instructions)`. Keeping the system prompt identical ensures a controlled comparison and tests deterministic enforcement under worst-case compliance.

5. **Output guard action (block vs redact):**
   - `docs/SPEC.md` says "block or redact external links and Markdown images."
   - **Actual code (`guards/output.py`, `gateway/pipeline.py`):** always hard-blocks the entire response and replaces it with `[BLOCKED BY OUTPUT GUARD]`. No partial redaction is implemented.

6. **LLM providers (Gemini / Ollama / Groq):**
   - `docs/SPEC.md` mentions "Groq/Gemini free tier, or Ollama".
   - **Actual code (`victim/rag_bot.py`):** supports **Groq** and **local Ollama** only. Gemini API integration is not implemented.

7. **Attack data (`deepset/prompt-injections`):**
   - `docs/SPEC.md` lists `deepset/prompt-injections` in the technology stack table.
   - **Actual repo (`bench/attacks/`):** contains `attacks.json` (32 team-written), `heldout.json` (14 AI-written after code review), and `legit.json` (20 legitimate cases). No `deepset/prompt-injections` dataset is bundled in the repository.

8. **Unused helper function:**
   - `guards/context.py` defines `check_context(documents)`, which is not called anywhere by `gateway/pipeline.py` (the pipeline calls `scan_document()` and `wrap_untrusted()` per document).

9. **Demo & NovaTech authentication boundaries:**
   - **`/chat`, `/logs`, `/logs/{session_id}`, `/demo/auth/verify`, and `/demo/run` (`protected=false`)** now enforce `WARDEN_ADMIN_KEY` via `X-Warden-Key` (`gateway/auth.py`, `hmac.compare_digest`, fail-closed when unset), and `viewer/demo.html` / `viewer/index.html` keep `adminKey` in JS memory only with no hardcoded passwords.
   - **Remaining gap:** `gateway/auth_db.py` (used by NovaTech home `/`) still seeds demo passwords and `DEFAULT_OVERRIDE_KEY="12"`, `/demo/upload` is unauthenticated, and `chatDenied` in `/demo` remains a browser `localStorage` flag.

10. **`Components of WardenAI.txt` was incomplete:**
    - Sections 3 through 8 were blank headings; updated to match the actual codebase.

11. **Deliverables folder convention:**
    - Prompts named `docs/...` paths, while the user instructed placing all newly generated deliverables inside `DOCUMENTS/` at repo root. All newly generated Round 1 deliverables live under `DOCUMENTS/`, while `docs/portal/_RULES.md`, `docs/portal/FACTS.md`, and `docs/tools/make_facts.py` remain at their original `docs/` paths.
