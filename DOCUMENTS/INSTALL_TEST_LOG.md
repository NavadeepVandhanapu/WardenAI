# Fresh-Clone Installation Verification Log

Date: 2026-12-23
Tested repo: `https://github.com/NavadeepVandhanapu/WardenAI.git`
Tested commit: `58c2d49` ("Add role-based login, inspector controls, file upload, and live audit cards")
Temp directory (outside workspace): `C:\Users\navad\.gemini\antigravity\brain\b7f4c0fb-b12b-47a7-b6df-cba79b9ae82d\scratch\wardenai_fresh_test`
OS / Python: Windows / Python 3.11.9

No repository source code was modified during this verification.

## Step-by-Step Results

1. **Git clone public repo**
   - Attempt 1 (sandboxed): failed due to sandbox DNS restriction (`Could not resolve host: github.com`).
   - Attempt 2 (network enabled): **PASS** — cloned commit `58c2d49` cleanly without credentials.

2. **Create fresh virtual environment (`python -m venv .venv`)**
   - **PASS** — completed in `33s`.

3. **Install dependencies (`pip install -r requirements.txt`)**
   - Attempt 1 (sandboxed): failed due to sandbox DNS restriction (`getaddrinfo failed` on PyPI).
   - Attempt 2 (network enabled, wheels cached locally): **PASS** — completed in `5m 29s` (most time spent unpacking `torch==2.16.0` and `transformers==5.27.1`). All 10 pinned top-level packages installed with exit code `0`.

4. **Copy `.env.example` to `.env`**
   - **PASS** — copied cleanly (`Copy-Item .env.example .env`).

5. **Run `bench/run_eval.py --dry-run --repeats 1 --limit 2`**
   - **PASS** — exited `0`, ran in rules-only mode (`WARDEN_CLASSIFIER=off`), produced dry-run report with `0` failed runs (`guard_overhead`: mean `0.54 ms`, median `0.42 ms`, p95 `1.02 ms`).

6. **Run `pytest` inside fresh clone**
   - Attempt 1 (run from parent workspace CWD passing clone path as argument): **FAIL** — `PermissionError: [WinError 5] Access is denied: 'C:\Users\navad\My Documents'` while pytest walked parent directories. **Guide updated:** explicitly warn users to `cd WardenAI` first and added a troubleshooting entry.
   - Attempt 2 (`Set-Location` inside fresh clone, then `.\.venv\Scripts\python.exe -m pytest -q`): **PASS** — **`112 passed in 4.27s`**, matching `docs/portal/FACTS.md`.

7. **Start `uvicorn` (`WARDEN_CLASSIFIER=off`, port `8019`) and probe routes**
   - Attempt 1 (PowerShell `Invoke-WebRequest`): server returned `GET /demo HTTP/1.1 200 OK`, then `Invoke-WebRequest` raised `ReadConsoleOutput: Access is denied` inside the headless tool shell. (Interactive user terminals do not hit this.)
   - Attempt 2 (Python `httpx.get` inside same command, stopping process cleanly afterward): **PASS** — exited `0`:
     - `GET /demo` -> `200`
     - `GET /viewer` -> `200`
     - `GET /logs` -> `200`
     - `GET /demo/summary` -> `200`

## Summary Notes

- All core setup steps succeeded from a fresh clone of the public GitHub repository with no code edits.
- First-time `pip install -r requirements.txt` is slow (`5m 29s` even with cached wheels on Windows) because `torch` and `transformers` are pinned directly in `requirements.txt`; this is explicitly noted in `07_installation_guide.txt`.
- Running live `demo_attack.py`, `demo_protected.py`, and full Ollama/Groq benchmarks was not repeated during the fresh-clone check to avoid altering results or burning API quota; they were already tested in the workspace earlier.
