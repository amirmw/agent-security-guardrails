# AI Coding Agent Security Guardrails & Scanner (`agent-security-guardrails`)

Drop-in **security rulesets** (`.cursorrules`, `ANTIGRAVITY_SECURITY.md`, `SYSTEM_GUARDRAILS.md`) plus a **zero-dependency Python static scanner** designed to catch common vulnerabilities introduced by AI-generated code (leaked secrets, unsafe `eval`/`exec`, raw SQL interpolation, wildcard CORS, React `dangerouslySetInnerHTML`, and `javascript:` XSS vectors) before code ever hits production.

## Why Developers Use This

AI coding agents accelerate delivery 5–10x, yet skeptics rightly distrust unreviewed AI output. Pairing deterministic engineering guardrails with automated static checks keeps velocity high without shipping fragile boilerplate or security holes.

## Drop-In Rulesets Included

- **`rules/agent-security.md`** — Universal prompt & workspace rules for Antigravity, Cursor, Copilot, and Claude Code enforcing multi-tenant isolation, CSP/URL validation, and secret hygiene.
- **`scanner/ai_sec_scan.py`** — Fast zero-dependency Python (`3.9+`) static analyzer scanning `src/`, `app/`, and `server/` directories in milliseconds (also runs inside GitHub Actions CI).

## Quick Start

```bash
git clone https://github.com/amirmw/agent-security-guardrails.git
cd agent-security-guardrails

# Scan any codebase directory before deploy
python -m scanner.ai_sec_scan ./your-project --strict
```

## Run Tests

```bash
python -m unittest discover -s tests -v
```

---

Authored by [**Amirhossein Shirmohammadi (امیرحسین شیرمحمدی)**](https://amirhosseinshirmohammadi.ir)
