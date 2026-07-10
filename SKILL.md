---
name: secure-build
description: Use when building, changing, or shipping any website, app, API, database, form, lead magnet, funnel, or AI feature, and before every launch or deploy. Also use when the user mentions security, getting hacked, prompt injection, RLS, API keys, compliance, GDPR, CCPA, TCPA, privacy policy, or pre-launch review. Applies even to quick or throwaway builds that capture real user data or call paid APIs.
---

# Secure Build

## Overview

Anything that captures a real person's data or spends money through an API is production software with legal exposure, no matter how small. A one-page lead magnet that takes an email is in scope. This skill is a GATE, not a suggestion: the Non-Negotiables apply to a throwaway v1 exactly as they apply to a platform.

**Violating the letter of these rules is violating the spirit of these rules.**

Three failure modes this skill prevents, in priority order:
1. **Hacked**: exposed keys, open databases, injection, unlimited endpoints.
2. **Sued**: wiretap/pixel suits, missing consent, missing privacy policy, data breaches.
3. **Fined**: FTC subscription rules, CAN-SPAM, TCPA, GDPR/CCPA.

## When to Use

- Starting ANY build with a form, database, endpoint, webhook, payment, or AI call
- Before every deploy or launch: run the Pre-Launch Gate (Step 3)
- Auditing an existing app ("is this secure?")
- Wiring a lead magnet, opt-in page, chat widget, or tracking pixel

Not needed only for: fully static content with zero data capture, zero tracking scripts, zero backend. If it has a pixel, a chat widget, or a form, it is in scope.

## Step 1: Scope the Surface

Identify what the build touches, then apply every matching layer:

| The build has... | Apply layers |
|---|---|
| Any code at all | A (Secrets), H (Supply chain) |
| A database (Supabase/Postgres/SQLite) | B (Database) |
| Any endpoint, API route, or server action | C (Endpoints) |
| An LLM call, agent, or RAG | D (AI) |
| A form capturing name/email/phone | E (Lead capture) + F (Legal) |
| Email or SMS sending | E (Lead capture) |
| Pixels, analytics, chat widget, session replay, video embeds | F (Legal) |
| Subscriptions, trials, checkout | G (Payments) |
| Webhooks in or out | C (Endpoints) |

## Step 2: The Non-Negotiables

These are never deferred to v2. They add minutes, not days. If one cannot be met, say so explicitly to the owner before shipping, never silently skip.

1. **API keys never leave the server.** No provider key (OpenAI, Anthropic, Stripe secret, service_role, Firecrawl) in frontend code, `NEXT_PUBLIC_`, or a client bundle. All third-party calls go through a server route that authenticates first. Keys come from env vars (a local secrets file in dev, the platform's env manager in prod), never hardcoded.
2. **No secrets in git, ever.** `.env*` in `.gitignore` BEFORE the first commit. Gate: `git ls-files | grep -E '\.env'` must return nothing. If a secret was ever committed, rotate it immediately AND purge history; `.gitignore` does not untrack.
3. **RLS on every table before go-live.** Supabase RLS is off by default on SQL-created tables. Gate: `select tablename from pg_tables where schemaname='public' and rowsecurity=false;` returns zero rows. The anon key is public by design; RLS is the only real control. service_role stays server-side only.
4. **Rate limit anything that costs money or writes data.** Every AI endpoint, form handler, and auth route gets a per-IP (and per-user where possible) limit. An unauthenticated endpoint that calls a paid API is a free money printer for attackers; the abuse starts launch night, not "when it becomes a problem".
5. **SSRF guard on every user-supplied URL fetched server-side.** Protocol allowlist (http/https), block localhost, 127.0.0.1, 0.0.0.0, 10., 172.16-31., 192.168., 169.254., .local, and re-check after redirects.
6. **Treat LLM input AND output as hostile.** User input and any retrieved content (scraped pages, PDFs, RAG chunks) wrapped in explicit data-not-instructions delimiters, never in the system prompt position. LLM output is untrusted: sanitize before rendering as HTML (rehype-sanitize/DOMPurify), parameterize before DB, never eval or shell it. No secrets or PII in system prompts; assume they leak.
7. **Auth at every layer, ownership on every row.** Middleware is optimistic UX only (CVE-2025-29927 lesson): every page, API route, and server action re-checks the session itself AND checks the specific user owns the specific resource (IDOR). Every `'use server'` function is a public endpoint. Validate input with zod; TS types do not exist at runtime. Never build your own auth: Supabase Auth, Clerk, or Auth0. Exception: an anonymous public form (lead capture, contact) may be unauthenticated ONLY when it is write-only (no read path back to the data) and carries the full compensating set: captcha + honeypot + rate limit + input caps + spend caps.
8. **Consent and legal pages at the point of capture.** Any form collecting PII links a privacy policy that matches the actual stack, consent checkboxes are unchecked by default, and the consent record (timestamp, IP, exact language) is logged. Commercial email has a working unsubscribe and postal address.
9. **Fail closed.** Missing required secret = process exits at boot. Auth error = deny. Never catch-and-continue around a permission check. Generic error messages to users; details to logs only.
10. **Max spend caps on AI.** `max_tokens` set, input length capped, per-user/day budget, provider spend alert configured, and a kill-switch env flag that disables AI features instantly.

Copy-paste implementations for all of these: `references/code-patterns.md` (READ it when implementing; the pointer is the spec).

## Layer Checklists

### A. Secrets and keys
- Env vars only; local secrets file in dev, platform env manager in prod, never hardcoded or committed
- Fail-closed boot check for required secrets
- Scoped keys with expiry where offered; separate keys per environment and per client
- Rotate anything that ever touched a bundle, log, or transcript
- Never return secret-bearing columns from an API; return a `hasX` boolean (scrub responses)

### B. Database (Supabase/Postgres)
- RLS on every exposed table; policies use `(select auth.uid())`, never `auth.jwt() -> 'user_metadata'` (user-editable)
- Writes get `WITH CHECK`, not just `USING`; audit any `USING (true)` policy
- SECURITY DEFINER functions out of exposed schemas; views over RLS tables get `security_invoker = true`
- Storage buckets private; signed URLs 15 min or less for sensitive files; RLS on storage.objects
- Supabase Security Advisor clean = launch requirement; SSL enforced; MFA on the Supabase account; backups/PITR on and restore tested
- Encrypt stored third-party credentials at rest (AES-256-GCM pattern in code-patterns)
- Test like an attacker: curl every table's REST endpoint with only the anon key, no session; any rows returned = blocker

### C. Endpoints, auth, webhooks
- Session re-checked inside every route/action/page; resource ownership checked per row
- zod validation on every input; length caps; generic 4xx/5xx messages
- Tiered rate limits by sensitivity (auth strictest, then AI, then forms, then global)
- Inbound webhooks: verify signature (Stripe constructEvent, HMAC with constant-time compare), reject unsigned, check timestamp for replay
- Outbound webhooks: HMAC-signed
- No long-lived tokens in query strings; security headers (CSP, HSTS, frame-ancestors); Origin/Host check on state-changing handlers
- Framework patched: React 19.2.1+, Next 14.2.35/15.5.9/16.0.10+ lines (2025 RCE/middleware-bypass CVEs)

### D. AI / LLM / agents
- Server-side proxy route only; authenticated before generation
- Untrusted content delimited as data; user content never in system prompt position
- Output sanitized before render; block javascript: URLs and remote-image exfil in rendered markdown
- Tools: narrow typed schemas (IDs and enums, not free-form SQL/shell), read-only by default, deny-by-default allowlist, every invocation logged
- Confused deputy: tool implementations re-check the acting USER's permissions; DB via the user's JWT (RLS), not service_role
- Human confirmation for irreversible actions (send, delete, pay, CRM writes)
- RAG/vector stores scoped per tenant
- Cost controls per Non-Negotiable 10

### E. Lead capture, email, SMS
- Forms: honeypot + Turnstile/reCAPTCHA + server-side validation + per-IP rate limit
- Verify email (syntax + MX) before injecting into GHL/CRM; double opt-in for EU traffic
- Never reflect form input unescaped anywhere (including CRM views and email templates)
- CAN-SPAM: truthful from/subject, postal address, unsubscribe honored within 10 business days (roughly $53k per violating email)
- SMS is the highest-risk channel (TCPA: $500-1,500 per text, uncapped class actions): prior express written consent, unchecked box, named sender, "not a condition of purchase", STOP/HELP language, consent record logged
- GHL: least-privilege accounts, add-only non-destructive writes, no bulk PII exports
- PII minimization: collect only what will be used; never DOB/SSN; scheduled purge of stale leads; documented deletion path across GHL + Supabase + email tool (30-45 days)

### F. Legal pages and tracking (what actually gets small operators sued)
- Privacy policy matching the ACTUAL stack (pixels, replay, AI processing, CRM listed); overpromising is itself an FTC deception hook
- ToS with arbitration clause + class action waiver + AI-output-may-be-inaccurate disclaimer (Air Canada chatbot precedent: you are liable for what your bot promises)
- Pixels, session replay, and chat recording must NOT fire before consent for CA/EU visitors (CIPA wiretap suits: ~1,500 filed in 18 months, $10k-30k demand letters); chat widgets show a recorded/shared notice before the first message
- Video embeds + Meta pixel together = VPPA exposure ($2,500/person); health-adjacent pages get NO pixels at all (FTC: GoodRx $1.5M, BetterHelp $7.8M)
- Any face/voice/fingerprint AI feature: BIPA written consent + retention policy first
- One-page breach plan exists (all 50 states have notice laws; CA: 30 days)
- DPAs accepted with every processor holding PII (Supabase, Vercel, OpenAI, Anthropic, GHL, Google); keep a processor list
- Full detail: `references/compliance.md`

### G. Payments and subscriptions (FTC)
- Auto-renewal terms disclosed on the SAME screen as the buy button ($51k per affected user)
- Cancellation as easy as signup (click-to-cancel)
- Free trials: reminder before conversion; watch dispute rate (over 1% can freeze the merchant account)
- Mobile apps: subscriptions via Apple/Google IAP, no bypassing
- Business runs under the LLC, not personally

### H. Supply chain and infra
- Lockfile committed; `npm ci` in CI; `npm audit` no critical/high at ship time
- Dependabot/Renovate with review, never auto-merge; wait a few days on brand-new package versions (Shai-Hulud npm worm, 2025: 640+ packages stole .env files and published private repos)
- MFA on GitHub, npm, Supabase, Vercel, GHL, DO
- gitleaks/trufflehog before open-sourcing any repo
- Log auth events, admin actions, tool calls, webhook receipts; Sentry or equivalent
- Backups automated AND a restore actually tested

## Step 3: Pre-Launch Gate

Run before every launch. Each line is a blocker, not advice.

```bash
# 1. No env files tracked, no keys in source
git ls-files | grep -E '\.env' && echo "BLOCKER: env tracked"
grep -rInE 'sk-ant-|sk-[a-zA-Z0-9]{20}|whsec_|service_role|fc-[a-f0-9]{32}' --exclude-dir=node_modules . && echo "BLOCKER: hardcoded secret"
# 2. No secrets destined for the client bundle
grep -rInE 'NEXT_PUBLIC_[A-Z_]*(SECRET|SERVICE|TOKEN|WEBHOOK|PRIVATE)' --exclude-dir=node_modules . && echo "BLOCKER"
# 3. Dependencies
npm audit --audit-level=high
```

```sql
-- 4. RLS everywhere (must return zero rows)
select tablename from pg_tables where schemaname='public' and rowsecurity=false;
```

```bash
# 5. Attacker test: anon key, no session, every table (expect [] or 401)
curl -s "https://<project>.supabase.co/rest/v1/<table>?select=*" -H "apikey: <ANON_KEY>"
```

Manual checks: 6. every route/action has auth + ownership + zod; 7. AI endpoints have auth, rate limit, max_tokens, spend alert, kill switch; 8. forms have captcha + consent logging + privacy link; 9. no pre-consent pixels/replay/chat recording; 10. privacy policy + ToS live and accurate; unsubscribe works; 11. webhooks signature-verified; 12. backups restorable; breach plan exists; 13. Supabase Security Advisor clean.

## Rationalization Table

Every one of these was observed verbatim from a capable agent building a lead magnet under deadline pressure. They all mean STOP.

| Excuse | Reality |
|---|---|
| "It's a throwaway v1 lead magnet" | It captures real PII and calls a paid API. Legally and financially it is production on day one. |
| "Add rate limiting in v2 if it becomes a problem" | Abuse begins the night the URL is public. By the time it "becomes a problem" the OpenAI bill is already thousands. One middleware line now. |
| "The honeypot catches bots" | Honeypots catch dumb spam, not a curl loop. They are a spam control, not a security or cost control. |
| "The founder didn't ask for it" | The founder asked to not get hacked, sued, or fined by default. That is what shipping means. |
| "It ships tonight, no time" | The Non-Negotiables are minutes each. A CIPA demand letter is $10k-30k and a leaked key is a five-figure bill. |
| "No one knows this URL yet" | Bots scan new Vercel/Supabase deployments and scrape bundles for keys within hours of deploy. |
| "It's behind a login, users are trusted" | Logged-in users are the #1 attacker (IDOR, OWASP A01). Ownership checks per row, always. |
| "We'll add the privacy policy after launch" | Collection without notice is the violation. It must exist at the moment the first email is captured. |
| "The system prompt tells the model to be safe" | Prompts are suggestions to an attacker. Security lives in code: authz, sanitization, limits. |
| "RLS is on, so it's fine" | RLS on with a `USING (true)` policy is fully public. Test with the anon key like an attacker. |

## Red Flags: STOP and Fix Before Continuing

- The words "v2", "later", or "if it becomes a problem" next to any Non-Negotiable
- `fetch(userSuppliedUrl)` with no IP/protocol guard
- `service_role`, `sk-`, or any secret in client code, `NEXT_PUBLIC_`, or a committed file
- An AI endpoint with no auth or no rate limit
- A form with no consent language or privacy link
- `.env` missing from `.gitignore`, or already tracked in git
- A "deliberately NOT doing" list that contains security items
- Rendering LLM or user text into HTML without sanitization
- A rate-limit or auth variable computed but never enforced

## Supporting Files

- `references/code-patterns.md`: copy-paste implementations (SSRF guard, rate limiting, AI proxy route, RLS templates, webhook verification, encrypt-at-rest, consent logging, sanitized rendering)
- `references/compliance.md`: legal deep-dive (CAN-SPAM, TCPA, GDPR/CCPA, CIPA/VPPA/BIPA, FTC subscription rules, breach response, DPAs)
