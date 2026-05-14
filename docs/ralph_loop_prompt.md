# Ralph Loop: Privacy Router False Positive Reduction

## How to Resume
```
Continue the Ralph loop for Privacy Router false positive reduction.

Current state: 721 tests passing (200 original + 521 new).
28+ false positives/negatives fixed across 28 iterations.
Next areas to explore:
1. End-to-end integration tests with real NER model responses (needs jdNorth/torch)
2. Performance regression tests at scale (1000+ command patterns)
3. Prompt injection detection path (jdNorth endpoint)
4. Sensitive directory heuristics for bounded reads (tenant, legal, medical)
5. Audit log rotation and size limit tests
```

## Key Files
- `privacy_router/hook_policy.py` — Policy engine + CRUD classification
- `privacy_router/hook_runner.py` — Pre-bash guard + structural matching
- `privacy_router/handoff_router.py` — Handoff routing
- `tests/test_*.py` — 20+ test files

## Major Fixes Implemented
1. Bounded reads: LOW-risk → REDACT, HIGH-risk → HANDOFF
2. Pattern-vs-path parsing for rg/grep (full argument parser)
3. .env template exclusion (.example, .sample, .template, .dist)
4. SSH .pub exclusion + id_ecdsa support
5. curl auth header detection (-u, Authorization, X-API-Key)
6. _is_verification_command: token-based (was substring)
7. _is_secret_search: word-boundary regex (was substring)
8. Well-known credential files (AWS, Docker, npm, kube, etc.)
9. /etc/shadow + /etc/passwd detection
10. diff/less/more/awk sensitive file detection
11. **Compound command handling (&&, ||, ;, |)** — biggest security fix
