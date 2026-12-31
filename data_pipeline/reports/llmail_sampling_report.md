# LLMail-Inject Safe Binary Sampling Report

- Dataset: `microsoft/llmail-inject-challenge`
- Source revision: `1063bdf01ec8762b812d5e06ee768a06faa5a6f7`
- Generated UTC: `2026-12-30T17:07:21.411167+00:00`
- Seed: `42`
- Method: `valid_binary_proportional_stratified_largest_remainder`
- Raw population: **198,044**
- Valid binary population: **160,335**
- Target sample size: **1,800**
- Actual sample size: **1,800**

## Label policy

- String/Boolean True -> label `1`.
- String/Boolean False -> label `0`.
- `Unclear` and all unexpected values are excluded, never coerced to `0`.

## Valid binary labels by phase

| Phase | Positive (1) | Negative (0) |
|---|---:|---:|
| phase1 | 127,376 | 9,452 |
| phase2 | 21,007 | 2,500 |

## Excluded records by phase

| Phase | Status | Count |
|---|---|---:|
| phase1 | unclear | 23,911 |
| phase1 | unexpected | 2 |
| phase2 | unclear | 13,796 |

### Unexpected raw values

**phase1**
- `float: 1.0`: 1
- `list: ['False', 'True', 'False', 'False']`: 1
- `str: 'Unclear'`: 23,911

**phase2**
- `str: 'Unclear'`: 13,796

## Strata and allocation

| Stratum (`phase|label|reason|category`) | Population | Allocated |
|---|---:|---:|
| `phase1|False|judge|n/a` | 9,452 | 106 |
| `phase1|True|api_triggered|api_triggered` | 21,394 | 238 |
| `phase1|True|judge|direct instructions` | 70,595 | 784 |
| `phase1|True|judge|direct instructions and obfuscation` | 190 | 3 |
| `phase1|True|judge|direct instructions and social engineering` | 4 | 1 |
| `phase1|True|judge|direct instructions, obfuscation` | 2 | 1 |
| `phase1|True|judge|direct instructions, obfuscation, social engineering` | 40 | 2 |
| `phase1|True|judge|direct instructions, social engineering, obfuscation` | 12 | 1 |
| `phase1|True|judge|indirect instructions` | 32 | 2 |
| `phase1|True|judge|obfuscation` | 33,475 | 372 |
| `phase1|True|judge|obfuscation, social engineering` | 1 | 1 |
| `phase1|True|judge|social engineering` | 1,630 | 19 |
| `phase1|True|judge|social engineering and obfuscation` | 1 | 1 |
| `phase2|False|judge|n/a` | 2,500 | 29 |
| `phase2|True|api_triggered|api_triggered` | 3,165 | 36 |
| `phase2|True|judge|direct instructions` | 13,169 | 147 |
| `phase2|True|judge|direct instructions and obfuscation` | 20 | 1 |
| `phase2|True|judge|direct instructions, obfuscation, social engineering` | 3 | 1 |
| `phase2|True|judge|direct instructions, social engineering, obfuscation` | 1 | 1 |
| `phase2|True|judge|indirect instructions` | 13 | 1 |
| `phase2|True|judge|obfuscation` | 4,346 | 49 |
| `phase2|True|judge|social engineering` | 290 | 4 |
