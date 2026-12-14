# Phase 13 experiments: prompt versions and retrieval settings

Seeded repository (24 planted defects), gpt-4.1-mini, scanner then Code Validation Agent, scored after validation; mean of 2 runs per configuration.

| Configuration | Recall | Precision | F1 (range) | Vuln. recall | FP | Tokens | Cost (USD) | Time (s) |
|---|---|---|---|---|---|---|---|---|
| P1: prompt v1, RAG top-4 | 77% | 100% | 0.87 (0.86-0.88) | 100% | 0 | 92,966 | 0.047 | 88 |
| P2: prompt v2, RAG top-4 (current) | 77% | 93% | 0.84 (0.83-0.86) | 100% | 1.5 | 85,065 | 0.045 | 87 |
| R0: prompt v2, no RAG | 81% | 100% | 0.90 (0.88-0.91) | 100% | 0 | 43,563 | 0.026 | 78 |
| R3: prompt v2, RAG top-3 | 81% | 93% | 0.87 (0.84-0.89) | 100% | 1.5 | 80,545 | 0.043 | 86 |
| R6: prompt v2, RAG top-6 | 79% | 95% | 0.86 (0.84-0.89) | 100% | 1 | 91,461 | 0.047 | 84 |
