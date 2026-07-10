# Secure Build

A security skill for AI coding agents (Claude Code, Cursor, and anything that reads markdown instructions). Apply it every time you build or ship a website, app, API, database, form, lead magnet, funnel, or AI feature.

It exists because AI-built apps fail the same three ways:

1. **Hacked**: exposed API keys, databases open by default, prompt injection, endpoints anyone can hammer.
2. **Sued**: tracking pixels firing before consent, chat widgets wiretapping visitors, missing privacy policies.
3. **Fined**: FTC subscription rules, CAN-SPAM, TCPA, GDPR/CCPA.

The skill turns all of that into a gate: a threat-surface scoping table, 10 Non-Negotiables that can never be deferred to "v2", layer-by-layer checklists, and a runnable Pre-Launch Gate with the exact commands to run before anything goes live.

## What's inside

| File | What it is |
|---|---|
| `SKILL.md` | The skill itself: scoping, Non-Negotiables, checklists, Pre-Launch Gate, rationalization table |
| `references/code-patterns.md` | Copy-paste implementations: SSRF guards, rate limiting, AI proxy routes, Supabase RLS templates, webhook verification, encrypt-at-rest, consent-logged lead capture |
| `references/compliance.md` | The legal half: CAN-SPAM, TCPA, GDPR/CCPA, the lawsuits actually hitting small operators, FTC subscription rules, breach response |

## Install (Claude Code)

```bash
git clone https://github.com/christianmcld/secure-build.git ~/.claude/skills/secure-build
```

That's it. Claude Code picks it up automatically and applies it when you build or ship anything with a form, database, endpoint, or AI call. You can also invoke it directly with `/secure-build`.

For other agents: paste `SKILL.md` into your system prompt or rules file (`.cursorrules`, `AGENTS.md`, etc.) and keep the `references/` files in the repo so the agent can read them when implementing.

## Why trust it

Sourced from the OWASP Top 10 (2025), the OWASP LLM Top 10, the 2025 Next.js and Supabase CVEs that burned real vibe-coded apps, FTC enforcement actions, and current privacy litigation patterns, then pressure-tested: an agent asked to "ship a lead magnet tonight" without this skill deferred rate limiting to v2, left an SSRF hole, and sent marketing email with no consent or unsubscribe. With the skill, it shipped all of it correctly.

## Disclaimer

The compliance reference is operating guidance, not legal advice. For real exposure (health data, biometrics, large lists), spend the hour with actual counsel.

## License

MIT. Use it, ship it, give it away.
