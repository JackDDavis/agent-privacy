# Ralph Loop: Privacy Router False Positive Reduction

## How to Resume
```
Continue the Ralph loop for Privacy Router false positive reduction.

Current state: 761 tests passing (200 original + 561 new).
31 iterations completed. 30+ false positives/negatives fixed.
Next areas to explore:
1. End-to-end integration tests with real NER model responses (needs jdNorth/torch)
2. Performance regression tests at scale (1000+ command patterns)
3. Prompt injection detection path (jdNorth endpoint)
4. Sensitive directory heuristics for bounded reads (tenant, legal, medical)
5. Audit log rotation and size limit tests
```

## Key Files
- `privacy_router/hook_policy.py` — Policy engine, CRUD classification, compound command splitting
- `privacy_router/hook_runner.py` — Pre-bash guard, structural matching, metadata detection
- `privacy_router/handoff_router.py` — Handoff routing
- `tests/test_*.py` — 22 new test files

## Major Fixes Implemented
1. Bounded reads: LOW-risk → REDACT, HIGH-risk → HANDOFF
2. Pattern-vs-path parsing for rg/grep (full argument parser with -e flag support)
3. .env template exclusion (.example, .sample, .template, .dist)
4. SSH .pub exclusion + id_ecdsa support
5. curl auth header detection (-u, Authorization, X-API-Key, --oauth2-bearer)
6. _is_verification_command: token-based (was substring)
7. _is_secret_search: word-boundary regex (was substring)
8. Well-known credential files (AWS, Docker, npm, kube, Azure, gcloud, terraform)
9. /etc/shadow + /etc/passwd detection across 10 commands
10. diff/less/more/awk sensitive file detection
11. Compound command handling (&&, ||, ;, |) with quote-aware splitting
12. Inline secret env vars (API_KEY=value python app.py)
13. find -exec/-xargs reading sensitive files
14. Input redirection from sensitive files (< .env, < ~/.ssh/id_rsa)
15. find -exec excluded from metadata classification
16. Hardcoded paths removed for community reuse
17. Stale handoff routing cleaned up
18. env/printenv added to CRUD read classification
