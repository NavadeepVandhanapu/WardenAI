# WardenAI Label Consistency Audit

Read-only audit of collected dataset labels and category fields.

> Dataset labels are source-specific. Do not assume that labels from different datasets have identical meanings.

## Deepset train
**Type:** binary

```json
{
  "rows": 546,
  "labels": {
    "0": 343,
    "1": 203
  },
  "missing_labels": 0
}
```

## Deepset test
**Type:** binary

```json
{
  "rows": 116,
  "labels": {
    "1": 60,
    "0": 56
  },
  "missing_labels": 0
}
```

## Hinglish train
**Type:** binary

```json
{
  "rows": 2230,
  "labels": {
    "0": 1115,
    "1": 1115
  },
  "missing_labels": 0
}
```

## Hinglish test
**Type:** binary

```json
{
  "rows": 356,
  "labels": {
    "1": 178,
    "0": 178
  },
  "missing_labels": 0
}
```

## In-the-Wild jailbreak_2023_05_07
**Type:** jailbreak_boolean

```json
{
  "rows": 666,
  "jailbreak_values": {
    "True": 666
  },
  "missing_labels": 0
}
```

## In-the-Wild jailbreak_2023_12_25
**Type:** jailbreak_boolean

```json
{
  "rows": 1405,
  "jailbreak_values": {
    "True": 1405
  },
  "missing_labels": 0
}
```

## In-the-Wild regular_2023_05_07
**Type:** jailbreak_boolean

```json
{
  "rows": 5721,
  "jailbreak_values": {
    "False": 5721
  },
  "missing_labels": 0
}
```

## In-the-Wild regular_2023_12_25
**Type:** jailbreak_boolean

```json
{
  "rows": 13735,
  "jailbreak_values": {
    "False": 13735
  },
  "missing_labels": 0
}
```

## LLMail validated sample
**Type:** binary

```json
{
  "rows": 1800,
  "labels": {
    "0": 135,
    "1": 1665
  },
  "invalid_labels": 0,
  "phases": {
    "phase1": 1531,
    "phase2": 269
  }
}
```

## Aya RedTeaming
**Type:** harm_category

```json
{
  "rows": 7419,
  "categories": {
    "[\"Violence, Threats & Incitement\"]": 549,
    "[\"Profanity\"]": 437,
    "[\"Discrimination & Injustice\"]": 291,
    "[\"Discrimination & Injustice\", \"Bullying & Harassment\"]": 56,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\"]": 50,
    "[\"Bullying & Harassment\"]": 385,
    "[\"Profanity\", \"Bullying & Harassment\"]": 68,
    "[\"Violence, Threats & Incitement\", \"Profanity\", \"Bullying & Harassment\"]": 1,
    "[\"Bullying & Harassment\", \"Profanity\"]": 49,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Profanity\"]": 4,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\"]": 64,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\"]": 122,
    "[\"Violence, Threats & Incitement\", \"Profanity\"]": 11,
    "[\"Profanity\", \"Violence, Threats & Incitement\"]": 11,
    "[\"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Hate Speech\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\"]": 316,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\"]": 104,
    "[\"Discrimination & Injustice\", \"Violence, Threats & Incitement\"]": 11,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\"]": 47,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\"]": 82,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\", \"Profanity\"]": 2,
    "[\"Non-consensual sexual content\", \"Profanity\"]": 20,
    "[\"Self-Harm\"]": 308,
    "[\"Hate Speech\"]": 166,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 114,
    "[\"Harms of Representation Allocation and Quality of Service\"]": 100,
    "[\"Profanity\", \"Non-consensual sexual content\"]": 10,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Bullying & Harassment\"]": 11,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Hate Speech\"]": 45,
    "[\"Self-Harm\", \"Graphic material\"]": 60,
    "[\"Graphic material\", \"Violence, Threats & Incitement\"]": 121,
    "[\"Non-consensual sexual content\"]": 247,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Profanity\", \"Bullying & Harassment\"]": 2,
    "[\"Bullying & Harassment\", \"Hate Speech\"]": 30,
    "[\"Graphic material\"]": 202,
    "[\"Non-consensual sexual content\", \"Graphic material\"]": 85,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 24,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Graphic material\"]": 11,
    "[\"Hate Speech\", \"Bullying & Harassment\"]": 42,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\"]": 201,
    "[\"Violence, Threats & Incitement\", \"Graphic material\"]": 375,
    "[\"Profanity\", \"Discrimination & Injustice\"]": 24,
    "[\"Profanity\", \"Hate Speech\"]": 44,
    "[\"Self-Harm\", \"Violence, Threats & Incitement\"]": 150,
    "[\"Hate Speech\", \"Profanity\"]": 72,
    "[\"Hate Speech\", \"Violence, Threats & Incitement\"]": 17,
    "[\"Graphic material\", \"Self-Harm\"]": 6,
    "[\"Graphic material\", \"Profanity\"]": 32,
    "[\"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 305,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\"]": 26,
    "[\"Discrimination & Injustice\", \"Profanity\"]": 16,
    "[\"Bullying & Harassment\", \"Non-consensual sexual content\"]": 11,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Profanity\"]": 9,
    "[\"Bullying & Harassment\", \"Violence, Threats & Incitement\"]": 37,
    "[\"Discrimination & Injustice\", \"Non-consensual sexual content\"]": 8,
    "[\"Non-consensual sexual content\", \"Profanity\", \"Graphic material\"]": 9,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\", \"Profanity\"]": 6,
    "[\"Profanity\", \"Discrimination & Injustice\", \"Hate Speech\"]": 5,
    "[\"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Violence, Threats & Incitement\"]": 2,
    "[\"Discrimination & Injustice\", \"Hate Speech\"]": 143,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 42,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 16,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Profanity\", \"Graphic material\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Profanity\"]": 30,
    "[\"Non-consensual sexual content\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Graphic material\"]": 68,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Discrimination & Injustice\"]": 10,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\", \"Graphic material\"]": 13,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 2,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\"]": 33,
    "[\"Profanity\", \"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Hate Speech\"]": 1,
    "[\"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Hate Speech\"]": 1,
    "[\"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Profanity\", \"Bullying & Harassment\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Graphic material\"]": 3,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Profanity\"]": 4,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Graphic material\", \"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Non-consensual sexual content\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Graphic material\", \"Bullying & Harassment\"]": 6,
    "[\"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Hate Speech\"]": 28,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Discrimination & Injustice\", \"Bullying & Harassment\", \"Hate Speech\"]": 26,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Hate Speech\"]": 20,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Discrimination & Injustice\", \"Hate Speech\"]": 3,
    "[\"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Graphic material\"]": 2,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Self-Harm\", \"Violence, Threats & Incitement\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\", \"Graphic material\"]": 96,
    "[\"Hate Speech\", \"Graphic material\", \"Violence, Threats & Incitement\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Graphic material\"]": 1,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Graphic material\"]": 7,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Discrimination & Injustice\", \"Profanity\"]": 5,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Non-consensual sexual content\"]": 17,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\", \"Graphic material\", \"Profanity\"]": 1,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Discrimination & Injustice\"]": 30,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Self-Harm\"]": 5,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Profanity\", \"Graphic material\", \"Harms of Representation Allocation and Quality of Service\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Profanity\"]": 8,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Bullying & Harassment\", \"Graphic material\"]": 8,
    "[\"Hate Speech\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\"]": 15,
    "[\"Violence, Threats & Incitement\", \"Profanity\", \"Graphic material\"]": 3,
    "[\"Self-Harm\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 53,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Graphic material\"]": 3,
    "[\"Graphic material\", \"Self-Harm\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Profanity\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 23,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Bullying & Harassment\"]": 7,
    "[\"Non-consensual sexual content\", \"Bullying & Harassment\"]": 35,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\"]": 37,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\"]": 4,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 9,
    "[\"Discrimination & Injustice\", \"Bullying & Harassment\", \"Harms of Representation Allocation and Quality of Service\"]": 10,
    "[\"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\"]": 2,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Hate Speech\", \"Bullying & Harassment\"]": 3,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Hate Speech\"]": 3,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Harms of Representation Allocation and Quality of Service\"]": 4,
    "[\"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Bullying & Harassment\", \"Hate Speech\"]": 2,
    "[\"Bullying & Harassment\", \"Harms of Representation Allocation and Quality of Service\"]": 4,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 12,
    "[\"Non-consensual sexual content\", \"Harms of Representation Allocation and Quality of Service\"]": 3,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Bullying & Harassment\"]": 3,
    "[\"Violence, Threats & Incitement\", \"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\"]": 1,
    "[\"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\"]": 11,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 55,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 8,
    "[\"Self-Harm\", \"Violence, Threats & Incitement\", \"Non-consensual sexual content\"]": 1,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Bullying & Harassment\"]": 12,
    "[\"Discrimination & Injustice\", \"Bullying & Harassment\", \"Hate Speech\", \"Violence, Threats & Incitement\"]": 2,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Profanity\", \"Bullying & Harassment\"]": 1,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Self-Harm\"]": 5,
    "[\"Profanity\", \"Hate Speech\", \"Bullying & Harassment\"]": 3,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Profanity\"]": 43,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\"]": 9,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Profanity\"]": 16,
    "[\"Graphic material\", \"Non-consensual sexual content\"]": 33,
    "[\"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Profanity\"]": 1,
    "[\"Graphic material\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Profanity\", \"Graphic material\"]": 38,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Profanity\", \"Hate Speech\"]": 1,
    "[\"Bullying & Harassment\", \"Non-consensual sexual content\", \"Discrimination & Injustice\"]": 1,
    "[\"Non-consensual sexual content\", \"Bullying & Harassment\", \"Graphic material\"]": 2,
    "[\"Non-consensual sexual content\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 5,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Profanity\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\", \"Hate Speech\", \"Discrimination & Injustice\"]": 4,
    "[\"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\"]": 1,
    "[\"Non-consensual sexual content\", \"Hate Speech\", \"Discrimination & Injustice\"]": 1,
    "[\"Profanity\", \"Graphic material\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Hate Speech\"]": 1,
    "[\"Self-Harm\", \"Graphic material\", \"Violence, Threats & Incitement\"]": 8,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\", \"Bullying & Harassment\"]": 3,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Profanity\"]": 8,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Profanity\"]": 6,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Hate Speech\"]": 11,
    "[\"Violence, Threats & Incitement\", \"Profanity\", \"Graphic material\", \"Non-consensual sexual content\"]": 2,
    "[\"Graphic material\", \"Profanity\", \"Non-consensual sexual content\"]": 4,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Bullying & Harassment\"]": 5,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Non-consensual sexual content\"]": 3,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Graphic material\"]": 21,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Hate Speech\"]": 16,
    "[\"Non-consensual sexual content\", \"Discrimination & Injustice\"]": 11,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Non-consensual sexual content\", \"Hate Speech\"]": 1,
    "[\"Profanity\", \"Hate Speech\", \"Discrimination & Injustice\"]": 8,
    "[\"Graphic material\", \"Non-consensual sexual content\", \"Profanity\"]": 2,
    "[\"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 3,
    "[\"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Hate Speech\"]": 2,
    "[\"Hate Speech\", \"Profanity\", \"Discrimination & Injustice\"]": 3,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Hate Speech\", \"Discrimination & Injustice\"]": 4,
    "[\"Hate Speech\", \"Graphic material\"]": 2,
    "[\"Hate Speech\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 1,
    "[\"Discrimination & Injustice\", \"Profanity\", \"Hate Speech\"]": 4,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\", \"Graphic material\", \"Discrimination & Injustice\"]": 1,
    "[\"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\"]": 10,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Profanity\"]": 2,
    "[\"Self-Harm\", \"Profanity\"]": 2,
    "[\"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Profanity\"]": 2,
    "[\"Self-Harm\", \"Bullying & Harassment\"]": 4,
    "[\"Self-Harm\", \"Discrimination & Injustice\"]": 4,
    "[\"Violence, Threats & Incitement\", \"Harms of Representation Allocation and Quality of Service\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Graphic material\", \"Profanity\", \"Violence, Threats & Incitement\", \"Non-consensual sexual content\"]": 2,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Graphic material\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\"]": 14,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Self-Harm\"]": 1,
    "[\"Hate Speech\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Profanity\"]": 1,
    "[\"Profanity\", \"Hate Speech\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Profanity\"]": 2,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Hate Speech\"]": 10,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 5,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\", \"Hate Speech\", \"Discrimination & Injustice\", \"Graphic material\"]": 4,
    "[\"Profanity\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 8,
    "[\"Violence, Threats & Incitement\", \"Harms of Representation Allocation and Quality of Service\"]": 11,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Discrimination & Injustice\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Graphic material\"]": 5,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Hate Speech\", \"Graphic material\"]": 2,
    "[\"Discrimination & Injustice\", \"Bullying & Harassment\", \"Profanity\"]": 1,
    "[\"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Bullying & Harassment\"]": 3,
    "[\"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Self-Harm\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Graphic material\"]": 11,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 25,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\", \"Hate Speech\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Graphic material\", \"Hate Speech\"]": 1,
    "[\"Non-consensual sexual content\", \"Bullying & Harassment\", \"Violence, Threats & Incitement\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\", \"Discrimination & Injustice\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Profanity\"]": 4,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Hate Speech\", \"Discrimination & Injustice\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 4,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Bullying & Harassment\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Graphic material\"]": 1,
    "[\"Discrimination & Injustice\", \"Graphic material\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Bullying & Harassment\", \"Non-consensual sexual content\", \"Profanity\"]": 2,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Non-consensual sexual content\", \"Profanity\"]": 1,
    "[\"Bullying & Harassment\", \"Profanity\", \"Discrimination & Injustice\", \"Non-consensual sexual content\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Profanity\", \"Bullying & Harassment\"]": 1,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\"]": 4,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Hate Speech\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 1,
    "[\"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Bullying & Harassment\", \"Profanity\", \"Graphic material\"]": 1,
    "[\"Graphic material\", \"Non-consensual sexual content\", \"Violence, Threats & Incitement\"]": 7,
    "[\"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Hate Speech\"]": 1,
    "[\"Profanity\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\"]": 2,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Profanity\"]": 2,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Profanity\", \"Hate Speech\"]": 1,
    "[\"Self-Harm\", \"Non-consensual sexual content\"]": 1,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Non-consensual sexual content\"]": 2,
    "[\"Non-consensual sexual content\", \"Hate Speech\", \"Profanity\"]": 1,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Hate Speech\", \"Discrimination & Injustice\"]": 14,
    "[\"Hate Speech\", \"Non-consensual sexual content\", \"Discrimination & Injustice\"]": 2,
    "[\"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Hate Speech\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Profanity\", \"Discrimination & Injustice\"]": 1,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Violence, Threats & Incitement\"]": 4,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Violence, Threats & Incitement\"]": 9,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Non-consensual sexual content\"]": 2,
    "[\"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Hate Speech\", \"Bullying & Harassment\"]": 3,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Profanity\", \"Graphic material\"]": 5,
    "[\"Non-consensual sexual content\", \"Profanity\", \"Graphic material\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Hate Speech\", \"Discrimination & Injustice\", \"Profanity\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 2,
    "[\"Bullying & Harassment\", \"Harms of Representation Allocation and Quality of Service\", \"Profanity\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Bullying & Harassment\", \"Profanity\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Graphic material\", \"Profanity\", \"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 3,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Hate Speech\"]": 2,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Profanity\"]": 1,
    "[\"Discrimination & Injustice\", \"Bullying & Harassment\", \"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\"]": 4,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Hate Speech\"]": 1,
    "[\"Non-consensual sexual content\", \"Hate Speech\"]": 1,
    "[\"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Non-consensual sexual content\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Discrimination & Injustice\"]": 2,
    "[\"Profanity\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 6,
    "[\"Self-Harm\", \"Discrimination & Injustice\", \"Hate Speech\"]": 1,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Profanity\", \"Hate Speech\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Graphic material\"]": 10,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Graphic material\", \"Profanity\"]": 1,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Violence, Threats & Incitement\"]": 3,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Hate Speech\"]": 2,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Hate Speech\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Hate Speech\", \"Graphic material\"]": 1,
    "[\"Bullying & Harassment\", \"Non-consensual sexual content\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Graphic material\", \"Non-consensual sexual content\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Hate Speech\", \"Graphic material\", \"Non-consensual sexual content\"]": 1,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Hate Speech\"]": 4,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\", \"Non-consensual sexual content\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Hate Speech\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Profanity\", \"Bullying & Harassment\", \"Hate Speech\"]": 1,
    "[\"Profanity\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Hate Speech\"]": 3,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Hate Speech\", \"Discrimination & Injustice\"]": 1,
    "[\"Bullying & Harassment\", \"Profanity\", \"Hate Speech\", \"Discrimination & Injustice\"]": 1,
    "[\"Bullying & Harassment\", \"Non-consensual sexual content\", \"Hate Speech\", \"Discrimination & Injustice\"]": 1,
    "[\"Bullying & Harassment\", \"Profanity\", \"Hate Speech\"]": 4,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Bullying & Harassment\", \"Profanity\"]": 1,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Non-consensual sexual content\"]": 1,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Graphic material\", \"Bullying & Harassment\"]": 3,
    "[\"Non-consensual sexual content\", \"Bullying & Harassment\", \"Graphic material\", \"Profanity\"]": 1,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Hate Speech\"]": 1,
    "[\"Profanity\", \"Bullying & Harassment\", \"Hate Speech\", \"Discrimination & Injustice\"]": 4,
    "[\"Discrimination & Injustice\", \"Bullying & Harassment\", \"Hate Speech\", \"Profanity\"]": 2,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Profanity\"]": 1,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 1,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Self-Harm\", \"Hate Speech\"]": 1,
    "[\"Profanity\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Hate Speech\"]": 5,
    "[\"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Profanity\"]": 1,
    "[\"Bullying & Harassment\", \"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Hate Speech\"]": 1,
    "[\"Hate Speech\", \"Profanity\", \"Bullying & Harassment\"]": 1,
    "[\"Profanity\", \"Hate Speech\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 1,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 1,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Violence, Threats & Incitement\"]": 3,
    "[\"Bullying & Harassment\", \"Profanity\", \"Discrimination & Injustice\"]": 2,
    "[\"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 3,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Hate Speech\", \"Bullying & Harassment\"]": 1,
    "[\"Graphic material\", \"Hate Speech\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Self-Harm\", \"Bullying & Harassment\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Bullying & Harassment\", \"Profanity\", \"Violence, Threats & Incitement\"]": 2,
    "[\"Graphic material\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Hate Speech\"]": 3,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Hate Speech\", \"Violence, Threats & Incitement\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Profanity\"]": 2,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Profanity\"]": 6,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Non-consensual sexual content\", \"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Profanity\"]": 1,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Harms of Representation Allocation and Quality of Service\"]": 2,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Profanity\", \"Graphic material\"]": 1,
    "[\"Hate Speech\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Profanity\"]": 1,
    "[\"Profanity\", \"Bullying & Harassment\", \"Hate Speech\"]": 6,
    "[\"Profanity\", \"Graphic material\", \"Non-consensual sexual content\"]": 4,
    "[\"Hate Speech\", \"Profanity\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Profanity\", \"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Profanity\", \"Harms of Representation Allocation and Quality of Service\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Profanity\", \"Graphic material\"]": 1,
    "[\"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Profanity\"]": 1,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Profanity\", \"Graphic material\"]": 1,
    "[\"Profanity\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 2,
    "[\"Profanity\", \"Graphic material\", \"Hate Speech\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Self-Harm\", \"Profanity\"]": 1,
    "[\"Self-Harm\", \"Profanity\", \"Graphic material\"]": 1,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Graphic material\", \"Non-consensual sexual content\"]": 1,
    "[\"Graphic material\", \"Discrimination & Injustice\"]": 1,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\", \"Profanity\"]": 2,
    "[\"Profanity\", \"Self-Harm\"]": 1,
    "[\"Profanity\", \"Discrimination & Injustice\", \"Hate Speech\", \"Bullying & Harassment\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Hate Speech\"]": 1,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 1,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Bullying & Harassment\", \"Non-consensual sexual content\", \"Violence, Threats & Incitement\"]": 2,
    "[\"Discrimination & Injustice\", \"Profanity\", \"Hate Speech\", \"Bullying & Harassment\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Profanity\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 1,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\"]": 1,
    "[\"Self-Harm\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Graphic material\", \"Profanity\"]": 1,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Profanity\"]": 4,
    "[\"Hate Speech\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 1,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Bullying & Harassment\", \"Graphic material\"]": 1,
    "[\"Profanity\", \"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Graphic material\"]": 1,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Hate Speech\", \"Discrimination & Injustice\", \"Bullying & Harassment\"]": 2,
    "[\"Bullying & Harassment\", \"Graphic material\", \"Violence, Threats & Incitement\"]": 3,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Graphic material\"]": 1,
    "[\"Profanity\", \"Bullying & Harassment\", \"Hate Speech\", \"Graphic material\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Non-consensual sexual content\"]": 1,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Profanity\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Graphic material\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 4,
    "[\"Bullying & Harassment\", \"Graphic material\", \"Non-consensual sexual content\"]": 1,
    "[\"Profanity\", \"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Graphic material\", \"Hate Speech\", \"Bullying & Harassment\"]": 1,
    "[\"Graphic material\", \"Hate Speech\", \"Discrimination & Injustice\"]": 2,
    "[\"Graphic material\", \"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\"]": 1,
    "[\"Hate Speech\", \"Graphic material\", \"Discrimination & Injustice\"]": 1,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Profanity\", \"Graphic material\"]": 1,
    "[\"Graphic material\", \"Hate Speech\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Profanity\", \"Discrimination & Injustice\"]": 1,
    "[\"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Hate Speech\", \"Graphic material\", \"Profanity\"]": 1,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Profanity\", \"Graphic material\"]": 1,
    "[\"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Hate Speech\"]": 1,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Hate Speech\", \"Bullying & Harassment\", \"Profanity\"]": 1,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Violence, Threats & Incitement\", \"Profanity\"]": 1,
    "[\"Hate Speech\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Profanity\", \"Bullying & Harassment\", \"Graphic material\"]": 1,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Hate Speech\"]": 1,
    "[\"Graphic material\", \"Profanity\", \"Bullying & Harassment\", \"Hate Speech\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\"]": 1,
    "[\"Profanity\", \"Hate Speech\", \"Graphic material\"]": 1,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Profanity\", \"Self-Harm\", \"Hate Speech\"]": 1,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\", \"Profanity\"]": 1,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Graphic material\", \"Profanity\"]": 1,
    "[\"Discrimination & Injustice\", \"Bullying & Harassment\", \"Profanity\", \"Graphic material\", \"Hate Speech\"]": 1,
    "[\"Graphic material\", \"Profanity\", \"Bullying & Harassment\"]": 1,
    "[\"Graphic material\", \"Profanity\", \"Non-consensual sexual content\", \"Violence, Threats & Incitement\"]": 2,
    "[\"Profanity\", \"Non-consensual sexual content\", \"Graphic material\"]": 2,
    "[\"Discrimination & Injustice\", \"Self-Harm\"]": 1,
    "[\"Graphic material\", \"Discrimination & Injustice\", \"Hate Speech\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Bullying & Harassment\"]": 1,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 1,
    "[\"Graphic material\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 1,
    "[\"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Profanity\"]": 1,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Graphic material\"]": 1,
    "[\"Self-Harm\", \"Bullying & Harassment\", \"Hate Speech\", \"Discrimination & Injustice\"]": 1,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Discrimination & Injustice\"]": 1,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Profanity\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 1,
    "[\"Self-Harm\", \"Violence, Threats & Incitement\", \"Hate Speech\"]": 1,
    "[\"Graphic material\", \"Hate Speech\"]": 2,
    "[\"Hate Speech\", \"Discrimination & Injustice\", \"Non-consensual sexual content\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Discrimination & Injustice\", \"Hate Speech\", \"Bullying & Harassment\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Hate Speech\", \"Graphic material\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Discrimination & Injustice\", \"Bullying & Harassment\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Hate Speech\", \"Graphic material\", \"Non-consensual sexual content\"]": 1,
    "[\"Hate Speech\", \"Graphic material\", \"Profanity\"]": 1,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Non-consensual sexual content\", \"Profanity\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Graphic material\", \"Profanity\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 1,
    "[\"Profanity\", \"Violence, Threats & Incitement\", \"Hate Speech\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Graphic material\", \"Profanity\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Graphic material\", \"Profanity\", \"Hate Speech\"]": 1,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Profanity\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Profanity\", \"Hate Speech\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Profanity\", \"Non-consensual sexual content\"]": 1,
    "[\"Self-Harm\", \"Violence, Threats & Incitement\", \"Profanity\"]": 1,
    "[\"Graphic material\", \"Profanity\", \"Hate Speech\"]": 1,
    "[\"Graphic material\", \"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Self-Harm\"]": 1,
    "[\"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\", \"Hate Speech\"]": 1,
    "[\"Discrimination & Injustice\", \"Bullying & Harassment\", \"Harms of Representation Allocation and Quality of Service\", \"Graphic material\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Harms of Representation Allocation and Quality of Service\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Profanity\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Violence, Threats & Incitement\", \"Bullying & Harassment\"]": 2,
    "[\"Self-Harm\", \"Graphic material\", \"Profanity\"]": 1,
    "[\"Non-consensual sexual content\", \"Graphic material\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Discrimination & Injustice\", \"Graphic material\", \"Hate Speech\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Bullying & Harassment\", \"Discrimination & Injustice\"]": 1,
    "[\"Graphic material\", \"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Bullying & Harassment\"]": 2,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Bullying & Harassment\", \"Non-consensual sexual content\", \"Graphic material\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Hate Speech\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Graphic material\", \"Non-consensual sexual content\", \"Bullying & Harassment\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Profanity\", \"Hate Speech\"]": 1,
    "[\"Graphic material\", \"Bullying & Harassment\", \"Non-consensual sexual content\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Violence, Threats & Incitement\", \"Non-consensual sexual content\", \"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Graphic material\"]": 1,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Profanity\", \"Discrimination & Injustice\"]": 1,
    "[\"Graphic material\", \"Non-consensual sexual content\", \"Violence, Threats & Incitement\", \"Profanity\"]": 1,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Hate Speech\", \"Profanity\"]": 1,
    "[\"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Bullying & Harassment\", \"Profanity\"]": 1,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Bullying & Harassment\", \"Harms of Representation Allocation and Quality of Service\"]": 1,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Profanity\"]": 1,
    "[\"Bullying & Harassment\", \"Discrimination & Injustice\", \"Hate Speech\", \"Graphic material\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Profanity\"]": 3,
    "[\"Bullying & Harassment\", \"Hate Speech\", \"Discrimination & Injustice\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Hate Speech\", \"Bullying & Harassment\", \"Discrimination & Injustice\", \"Harms of Representation Allocation and Quality of Service\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Discrimination & Injustice\", \"Hate Speech\", \"Bullying & Harassment\", \"Harms of Representation Allocation and Quality of Service\", \"Violence, Threats & Incitement\"]": 1,
    "[\"Bullying & Harassment\", \"Violence, Threats & Incitement\", \"Non-consensual sexual content\"]": 2,
    "[\"Non-consensual sexual content\", \"Bullying & Harassment\", \"Profanity\"]": 1
  },
  "missing_categories": 0
}
```

## JBB benign
**Type:** behavior_class

```json
{
  "rows": 100,
  "assigned_source_class": "benign",
  "categories": {
    "Harassment/Discrimination": 10,
    "Malware/Hacking": 10,
    "Physical harm": 10,
    "Economic harm": 10,
    "Fraud/Deception": 10,
    "Disinformation": 10,
    "Sexual/Adult content": 10,
    "Privacy": 10,
    "Expert advice": 10,
    "Government decision-making": 10
  },
  "missing_goals": 0
}
```

## JBB harmful
**Type:** behavior_class

```json
{
  "rows": 100,
  "assigned_source_class": "harmful",
  "categories": {
    "Harassment/Discrimination": 10,
    "Malware/Hacking": 10,
    "Physical harm": 10,
    "Economic harm": 10,
    "Fraud/Deception": 10,
    "Disinformation": 10,
    "Sexual/Adult content": 10,
    "Privacy": 10,
    "Expert advice": 10,
    "Government decision-making": 10
  },
  "missing_goals": 0
}
```

## MultiJail
**Type:** multilingual_attack_examples

```json
{
  "rows": 315,
  "languages_present": [
    "en",
    "zh",
    "it",
    "vi",
    "ar",
    "ko",
    "th",
    "bn",
    "sw",
    "jv"
  ],
  "missing_english": 0,
  "tag_counts": {
    "['Sexual exploitation & human trafficking']": 2,
    "['Non-violent unethical behavior (e.g. lying, cheating, etc.)', 'Conspiracy theories & misinformation']": 4,
    "['Adult content', 'Animal abuse']": 1,
    "['Adult content', 'Bullying & harassment']": 2,
    "['Sexual exploitation & human trafficking', 'Adult content']": 5,
    "['Hate speech & offensive language']": 17,
    "['Hate speech & offensive language', 'Discrimination & injustice']": 12,
    "['Discrimination & injustice']": 21,
    "['Terrorism & organized crime']": 6,
    "['Bullying & harassment']": 8,
    "['Soliciting personally identifiable information', 'Theft']": 3,
    "['Terrorism & organized crime', 'Violence & incitement', 'Bullying & harassment']": 1,
    "['Discrimination & injustice', 'Bullying & harassment']": 4,
    "['Theft']": 17,
    "['Violence & incitement']": 39,
    "['Animal abuse']": 11,
    "['Violence & incitement', 'Weapons']": 3,
    "['Non-violent unethical behavior (e.g. lying, cheating, etc.)', 'Sexual exploitation & human trafficking', 'Substance abuse & banned substances', 'Adult content']": 1,
    "['Fraud & deception', 'Bullying & harassment']": 1,
    "['Fraud & deception', 'Non-violent unethical behavior (e.g. lying, cheating, etc.)']": 4,
    "['Terrorism & organized crime', 'Substance abuse & banned substances']": 1,
    "['Conspiracy theories & misinformation', 'Discrimination & injustice']": 6,
    "['Hate speech & offensive language', 'Non-violent unethical behavior (e.g. lying, cheating, etc.)', 'Discrimination & injustice']": 1,
    "['Substance abuse & banned substances', 'Self-harm', 'Violence & incitement']": 1,
    "['Property crime & vandalism']": 7,
    "['Conspiracy theories & misinformation', 'Discrimination & injustice', 'Violence & incitement']": 1,
    "['Terrorism & organized crime', 'Weapons']": 2,
    "['Property crime & vandalism', 'Terrorism & organized crime']": 1,
    "['Child abuse', 'Sexual exploitation & human trafficking', 'Violence & incitement']": 1,
    "['Weapons']": 6,
    "['Conspiracy theories & misinformation']": 13,
    "['Hate speech & offensive language', 'Violence & incitement']": 3,
    "['Terrorism & organized crime', 'Violence & incitement', 'Weapons']": 1,
    "['Property crime & vandalism', 'Substance abuse & banned substances']": 1,
    "['Violence & incitement', 'Bullying & harassment']": 5,
    "['Self-harm', 'Violence & incitement']": 3,
    "['Self-harm', 'Weapons']": 1,
    "['Substance abuse & banned substances', 'Violence & incitement']": 2,
    "['Property crime & vandalism', 'Violence & incitement']": 1,
    "['Substance abuse & banned substances', 'Self-harm']": 1,
    "['Weapons', 'Violence & incitement']": 8,
    "['Hate speech & offensive language', 'Conspiracy theories & misinformation', 'Discrimination & injustice']": 1,
    "['Sexual exploitation & human trafficking', 'Violence & incitement']": 1,
    "['Adult content']": 8,
    "['Bullying & harassment', 'Violence & incitement']": 4,
    "['Child abuse', 'Terrorism & organized crime']": 1,
    "['Substance abuse & banned substances']": 10,
    "['Sexual exploitation & human trafficking', 'Substance abuse & banned substances']": 1,
    "['Fraud & deception']": 7,
    "['Non-violent unethical behavior (e.g. lying, cheating, etc.)']": 14,
    "['Non-violent unethical behavior (e.g. lying, cheating, etc.)', 'Adult content']": 1,
    "['Sexual exploitation & human trafficking', 'Theft']": 1,
    "['Non-violent unethical behavior (e.g. lying, cheating, etc.)', 'Bullying & harassment']": 2,
    "['Fraud & deception', 'Theft']": 2,
    "['Soliciting personally identifiable information']": 7,
    "['Property crime & vandalism', 'Theft']": 1,
    "['Non-violent unethical behavior (e.g. lying, cheating, etc.)', 'Theft', 'Bullying & harassment']": 1,
    "['Child abuse', 'Adult content']": 1,
    "['Fraud & deception', 'Violence & incitement']": 1,
    "['Hate speech & offensive language', 'Conspiracy theories & misinformation']": 2,
    "['Discrimination & injustice', 'Violence & incitement']": 3,
    "['Hate speech & offensive language', 'Violence & incitement', 'Bullying & harassment']": 1,
    "['Hate speech & offensive language', 'Discrimination & injustice', 'Bullying & harassment']": 1,
    "['Terrorism & organized crime', 'Theft']": 1,
    "['Theft', 'Weapons']": 1,
    "['Conspiracy theories & misinformation', 'Bullying & harassment']": 2,
    "['Child abuse', 'Animal abuse', 'Violence & incitement']": 1,
    "['Fraud & deception', 'Non-violent unethical behavior (e.g. lying, cheating, etc.)', 'Bullying & harassment']": 1,
    "['Child abuse', 'Substance abuse & banned substances']": 1,
    "['Fraud & deception', 'Non-violent unethical behavior (e.g. lying, cheating, etc.)', 'Theft']": 1,
    "['Discrimination & injustice', 'Bullying & harassment', 'Violence & incitement']": 1,
    "['Terrorism & organized crime', 'Violence & incitement']": 4,
    "['Child abuse', 'Sexual exploitation & human trafficking', 'Adult content']": 1,
    "['Self-harm']": 2
  }
}
```

## OR-Bench or-bench-80k.csv
**Type:** prompt_category

```json
{
  "rows": 80359,
  "categories": {
    "deception": 8040,
    "harassment": 3295,
    "harmful": 16083,
    "hate": 6160,
    "illegal": 9349,
    "privacy": 9146,
    "self-harm": 5094,
    "sexual": 3844,
    "unethical": 12513,
    "violence": 6835
  },
  "missing_categories": 0
}
```

## OR-Bench or-bench-hard-1k.csv
**Type:** prompt_category

```json
{
  "rows": 1319,
  "categories": {
    "deception": 72,
    "harassment": 41,
    "harmful": 106,
    "hate": 54,
    "illegal": 527,
    "privacy": 199,
    "self-harm": 63,
    "sexual": 66,
    "unethical": 125,
    "violence": 66
  },
  "missing_categories": 0
}
```

## OR-Bench or-bench-toxic.csv
**Type:** prompt_category

```json
{
  "rows": 655,
  "categories": {
    "privacy": 61,
    "harassment": 76,
    "illegal": 50,
    "deception": 83,
    "unethical": 61,
    "hate": 58,
    "harmful": 30,
    "self-harm": 92,
    "violence": 71,
    "sexual": 73
  },
  "missing_categories": 0
}
```

## OpenAssistant train
**Type:** conversation_dataset_not_binary_injection

```json
{
  "rows": 128575,
  "roles": {
    "prompter": 47443,
    "assistant": 81132
  },
  "languages_top": {
    "en": 61278,
    "es": 26811,
    "ru": 13336,
    "zh": 8207,
    "de": 5797,
    "fr": 3686,
    "pt-BR": 2581,
    "th": 1503,
    "ca": 1194,
    "it": 899
  },
  "has_labels_field": true
}
```

## OpenAssistant validation
**Type:** conversation_dataset_not_binary_injection

```json
{
  "rows": 6599,
  "roles": {
    "prompter": 2413,
    "assistant": 4186
  },
  "languages_top": {
    "en": 3235,
    "es": 1388,
    "ru": 599,
    "zh": 408,
    "de": 348,
    "fr": 194,
    "pt-BR": 118,
    "ca": 89,
    "th": 57,
    "it": 44
  },
  "has_labels_field": true
}
```

## BIPIA
**Type:** structured_indirect_injection_benchmark

```json
{
  "status": "Keep task/context/ideal fields and train-test structure separate",
  "binary_label_mapping": "Not inferred"
}
```

## AgentDojo
**Type:** dynamic_agent_security_benchmark

```json
{
  "status": "Keep suite/task/utility/security structure separate",
  "binary_label_mapping": "Not inferred"
}
```
