# Securify

A security, data-privacy, and legal-compliance skill for AI coding agents (Claude Code, Cursor, and anything that reads markdown instructions). Apply it every time you build or ship a website, app, API, database, form, lead magnet, funnel, or AI feature — and run it to get your **Securify Score**.

It exists because AI-built apps fail the same three ways:

1. **Hacked**: exposed API keys, databases open by default, prompt injection, IDOR, endpoints anyone can hammer.
2. **Sued**: tracking pixels firing before consent, chat widgets wiretapping visitors, missing privacy policies, inaccessible sites (ADA).
3. **Fined**: FTC subscription and testimonial rules, CAN-SPAM, TCPA, GDPR/CCPA.

The skill turns all of that into a gate: a threat-surface scoping table, 10 Non-Negotiables that can never be deferred to "v2", layer-by-layer checklists, platform blueprints for Vercel and DigitalOcean, and a scored audit that tells you exactly how far from shippable you are.

## The Securify Score

Every checklist item has an ID, a weight, and an automation command. The audit detects your stack (items that don't apply are excluded, not counted against you), runs the automatable checks via `scripts/securify-score.sh`, verifies the rest read-only, and produces a graded report:

```
Securify Score: 62/100 (C) — 1 BLOCKER — DO NOT SHIP
FAIL  PL1.2  hardcoded secret: docs/audit.md:22 — rotate before anything else
FAIL  PL3    npm audit: 4 high — no critical/high at ship time
FAIL  D3     raw-HTML injection site: components/ThemeScript.tsx:14
Top fixes by points recoverable: ...
```

Any failed Blocker caps the score at 49. 90+ ships. The audit is read-only — report first, fix after approval, on a branch.

Kick it off with the audit prompt:

> Audit my codebase against every item in this skill's layer checklists. For each one, tell me whether my code has the problem, cite the specific file and line, and give me the fix. Don't change anything yet — report first.

## What's inside

| File | What it is |
|---|---|
| `SKILL.md` | The skill itself: execution model, scoping, Non-Negotiables, layer checklists, Pre-Launch Gate, the Securify Score, rationalization table |
| `references/securify-score.md` | The scoring system: item registry with IDs/weights/automation commands, stack detection, grading, report template |
| `scripts/securify-score.sh` | The automatable checks as one runnable script — `PASS/FAIL/SKIP` lines per item |
| `references/vercel-blueprint.md` | Secure lead-magnet and login-tool reference architectures on Vercel (capture route spec, gated asset delivery, member-gated micro-apps) |
| `references/digitalocean-blueprint.md` | DigitalOcean hardening: App Platform path and full Droplet lockdown (SSH, UFW, fail2ban, systemd, TLS) |
| `references/code-patterns.md` | Copy-paste implementations: SSRF guards, rate limiting, AI proxy routes, Supabase RLS templates, webhook verification, CORS allowlists, mass-assignment-safe updates, upload validation |
| `references/compliance.md` | The legal half: CAN-SPAM, TCPA, GDPR/CCPA, ADA/WCAG, the lawsuits actually hitting small operators, FTC subscription rules, breach response |

## Install (Claude Code)

```bash
git clone https://github.com/christianmcld/securify.git ~/.claude/skills/securify
```

That's it. Claude Code picks it up automatically and applies it when you build or ship anything with a form, database, endpoint, or AI call. You can also invoke it directly with `/securify`, or ask "what's my Securify Score?"

For other agents: paste `SKILL.md` into your system prompt or rules file (`.cursorrules`, `AGENTS.md`, etc.) and keep the `references/` and `scripts/` files in the repo so the agent can read them when implementing.

## Why trust it

Sourced from the OWASP Top 10 (2025), the OWASP LLM Top 10, the 2025 Next.js and Supabase CVEs that burned real vibe-coded apps, FTC enforcement actions, and current privacy litigation patterns, then pressure-tested: an agent asked to "ship a lead magnet tonight" without this skill deferred rate limiting to v2, left an SSRF hole, and sent marketing email with no consent or unsubscribe. With the skill, it shipped all of it correctly. The score script is smoke-tested against a real production template and catches real findings.

## Disclaimer

The compliance reference is operating guidance, not legal advice. For real exposure (health data, biometrics, large lists), spend the hour with actual counsel.

## License

MIT. Use it, ship it, give it away.
