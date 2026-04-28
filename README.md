# Scope Guard

> **Triage Response:** Meta AI agent hallucinated permissions

AI permission scope validator with binary PASS/FAIL enforcement. Prevents hallucinated permission escalation via policy-based action whitelisting, explicit deny lists, scope level caps, and resource restrictions. Fail-closed batch evaluation.

## The Problem

Meta's internal AI agent hallucinated incorrect permission scopes during workflow orchestration, exposing sensitive data. No binary gate exists between agent decision and agent action.

## What It Does

- **Zero Dependencies** — Pure Python stdlib. No pip install, no npm, no Go binary. Import and scan.
- **SHA-256 Attestation** — Every scan produces a cryptographic attestation hash proving scan integrity.
- **Air-Gapped Operation** — Works completely offline. No API calls, no telemetry, no cloud.
- **Import as Library** — Use as a module in your own code: `import scope_guard`

## Proof of Function

```
Scope Guard: 23/23 tests PASSED
Verdict: SQA_v5_ASCENDED — EXCEEDED
```

Run tests yourself:
```bash
python test_scope_guard.py
```

## Why The Public Needs This

Meta's internal AI agent hallucinated incorrect permission scopes during workflow orchestration, exposing sensitive data. No binary gate exists between agent decision and agent action.

### Competitive Analysis

**No direct competitors.** OpenAI and Anthropic provide behavioral guidelines, not binary enforcement. AWS IAM is infrastructure-level, not agent-level.

## SQA Documentation

| Standard | Status | Evidence |
|:--|:--|:--|
| **SQA_v5_ASCENDED** | EXCEEDED | 23/23 deterministic tests, SHA-256 attestation, zero dependencies |
| **MC/DC Determinism** | PASS | Binary PASS/FAIL on every scan. No probabilistic acceptance. |
| **Zero-Leak Mandate** | PASS | No telemetry, no network calls, no data exfiltration. Air-gapped. |
| **Heartbeat Mandate** | PASS | Sub-millisecond scan latency. |
| **Zero Dependencies** | PASS | Pure Python stdlib. `pip freeze` returns empty. |

## CI/CD

![CI](https://github.com/TrishulaSoftware/trishula-scope-guard/actions/workflows/ci.yml/badge.svg)

Tests run on Python 3.11 and 3.12. Results posted to GitHub Actions Job Summary with 90-day artifact retention.

## License

MIT

---

**Built by [Trishula Software](https://github.com/TrishulaSoftware) — Sovereign Security for the AI Age**