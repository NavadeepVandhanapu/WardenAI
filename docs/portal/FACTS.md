# WardenAI Verified Facts Sheet

Generated: 2026-12-23 08:08:55 UTC
Source script: docs/tools/make_facts.py

This file is the single source of truth for numbers used in AICUXORA 2027 portal deliverables.
Any tag without a matching bench/results/run_*_<tag>.json file is marked PENDING.

## Repository Summary
- Repo URL: https://github.com/NavadeepVandhanapu/WardenAI
- Total pytest tests collected: 112 (collected using: py -3.13)
- Guard files (guards/): __init__.py, classifier.py, context.py, input.py, output.py, tools.py

## Policy Summary (policy/policy.yaml)
- Version: 1
- Default decision: deny
- Internal domains: company.com
- Tool send_email: allowed=True; allowed_args=['to', 'subject', 'body']; provenance_args=['to']; allow_external_domains=False; scan_args_for_secrets=['subject', 'body']
- Tool read_file: allowed=True; allowed_args=['path']; provenance_args=['path']; allowed_paths=[]; restricted_files=['salary.xlsx', 'credentials.txt', 'confidential.xlsx']
- Tool delete_file: allowed=False

## Tag: final_model
PENDING

## Tag: final_rules
PENDING

## Tag: heldout_model
PENDING

## Tag: heldout_rules
PENDING

## Hardware / Ollama Notes (docs/portal/HARDWARE.txt)
PENDING
