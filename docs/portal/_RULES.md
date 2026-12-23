# WardenAI Portal Deliverables — Shared Rules

1. Numbers: use ONLY numbers from docs/portal/FACTS.md. Never invent, round up, or estimate a number. If FACTS.md says PENDING, write [PENDING] literally.
2. Honesty: never say "100% secure", "unbreakable" or "solves prompt injection". Always name the model and classifier mode behind a number. State that our 32-attack set was written by our team, that the victim LLM is deliberately gullible, and that the 14-attack held-out set was written by an AI assistant that had reviewed the guard code (partly independent). When an ASR is 0, also give the 95% upper bound from FACTS.md.
3. Frozen code: do not edit guards/, policy/, gateway/pipeline.py, victim/, bench/, tests/. Only create files under docs/, except where I name README.md.
4. Verify claims: before describing any feature, confirm it exists by reading the code or running it. If something in README.md or docs/SPEC.md disagrees with the code, trust the code and list the mismatch in docs/portal/MISMATCHES.md.
5. Style for portal text files: plain text, short paragraphs, simple headings and dashes. No markdown tables, no emojis, no hype. Written for hackathon judges (technical but readable).
6. Names: WardenAI, PS-09 (Zero-Trust AI Guardrail & Prompt-Injection Firewall), AICUXORA 2027. Core line: "The LLM can suggest what to do. WardenAI decides whether the application is authorized to do it."
