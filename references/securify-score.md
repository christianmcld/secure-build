# Securify Score

A number you can hand to an owner: **0-100, one grade, one verdict.** The Score turns SKILL.md from a checklist into a gate with a pass mark.

Rules of the instrument:
- Every scored item comes from the CURRENT text of `SKILL.md` or a platform blueprint. Nothing else is scored.
- Only a **verified pass** earns points. "Looks fine" is `unverified` and earns zero.
- Any failed **Blocker** caps the score at 49 and stamps **DO NOT SHIP**, whatever else passed.
- The audit is **read-only**. Report first. Fix only after the owner approves, on a branch, per SKILL.md Step 0.

Notation in the tables below: `\|` inside a command is an escaped markdown pipe — drop the backslash when copying. Commands run from the target repo root. `script` means `scripts/securify-score.sh` already emits that line.

---

## 1. Weights

| Class | Points | What qualifies |
|---|---|---|
| **Blocker** | 10 | All ten Non-Negotiables (Step 2) and every Pre-Launch Gate line (Step 3), plus every line in a platform blueprint's own Gate section. |
| **Major** | 3 | Failure is directly exploitable or directly finable. Someone gets in, or someone gets a demand letter. |
| **Standard** | 1 | Hygiene. Real, but no single failure ends you. |

**Alias rule (no double counting).** A row whose condition is already scored elsewhere — a Non-Negotiable, a Gate line, or an earlier layer item — is marked `= <canonical id>` in the Weight column. It contributes **zero additional points**; the condition is scored once, under the canonical id. Aliased rows stay in the registry so a finding can be filed at the layer where it was found. If the canonical item is N/A for this target, the aliased row is scored in its own right at its class weight (Blocker 10 / Major 3 / Standard 1), so the check never silently disappears.

---

## 2. Item registry

### Non-Negotiables — N (Blocker, 10 each)

| ID | Item | Automation hint |
|---|---|---|
| N1 | API keys never leave the server. No provider key in frontend code, `NEXT_PUBLIC_`, or a client bundle. All third-party calls via an authenticating server route. Env vars only, never hardcoded. | `script` (PL1.2, PL2) + bundle grep V30 |
| N2 | No secrets in git, ever. `.env*` in `.gitignore` before the first commit; nothing env-shaped tracked. Committed secret = rotate AND purge history. | `script` — `grep -nE '(^\|/)\.env' .gitignore` and PL1.1 |
| N3 | RLS on every table before go-live. anon key is public by design; service_role stays server-side. | SQL (PL4) |
| N4 | Rate limit anything that costs money or writes data. Per-IP, and per-user where possible. | `grep -rInE -e 'rateLimit' -e 'ratelimit' -e 'Ratelimit' --exclude-dir=node_modules app lib pages` then confirm every money/write route is covered |
| N5 | SSRF guard on every user-supplied URL fetched server-side: protocol allowlist, resolve-then-check every answer, pin the vetted IP, re-check after redirects, IPv4 + IPv6 private ranges blocked. | `grep -rInE -e 'fetch\(\s*[a-zA-Z_$]' -e 'axios\.(get\|post)\(\s*[a-zA-Z_$]' --exclude-dir=node_modules .` then manual-verify each hit |
| N6 | Treat LLM input AND output as hostile. Untrusted content delimited as data, never in system-prompt position; output sanitized before render, parameterized before DB, never eval'd or shelled. No secrets/PII in system prompts. | manual-verify (see D2, D3) |
| N7 | Auth at every layer, ownership on every row. Middleware is optimistic UX only. Every page, route, and `'use server'` action re-checks the session AND the owner. zod on input. Never build your own auth. | manual-verify (route-by-route) |
| N8 | Consent and legal pages at the point of capture: privacy policy matching the stack, unchecked-by-default consent boxes, consent record (timestamp, IP, exact language) logged. Working unsubscribe + postal address on commercial email. | manual-verify + `grep -rInE -e 'checked' -e 'defaultChecked' --exclude-dir=node_modules app components` |
| N9 | Fail closed. Missing required secret = exit at boot. Auth error = deny. No catch-and-continue around a permission check. Generic errors out, details to logs. | `grep -rInE -e 'process\.exit\(1\)' -e 'throw new Error' lib/env.ts lib/*.ts` + manual-verify catch blocks |
| N10 | Max spend caps on AI: `max_tokens` set, input length capped, per-user/day budget, provider spend alert, kill-switch env flag. | `grep -rInE -e 'max_tokens' -e 'maxTokens' -e 'AI_DISABLED' --exclude-dir=node_modules .` |

### Pre-Launch Gate — PL (Blocker, 10 each)

Numbering follows SKILL.md Step 3. Gate line 1 carries two commands, so it splits into PL1.1 and PL1.2.

| ID | Gate line | Weight | Automation hint |
|---|---|---|---|
| PL1.1 | No env files tracked in git | = N2 | `script` — `git ls-files \| grep -E '(^\|/)\.env'` (a tracked `.env.example`/`.sample`/`.template` is allowed; anything else is a hit) |
| PL1.2 | No hardcoded secrets in source | = N1 | `script` — `grep -rInE -e 'sk-ant-' -e 'sk-[a-zA-Z0-9]{20}' -e 'whsec_' -e 'service_role' -e 'fc-[a-f0-9]{32}' --exclude-dir=node_modules .` |
| PL2 | No secrets destined for the client bundle | = N1 | `script` — `grep -rInE 'NEXT_PUBLIC_[A-Z_]*(SECRET\|SERVICE\|TOKEN\|WEBHOOK\|PRIVATE)' --exclude-dir=node_modules .` |
| PL3 | Dependencies clean at ship time | 10 | `script` — `npm audit --audit-level=high` |
| PL4 | RLS everywhere (zero rows returned) | = N3 | `select tablename from pg_tables where schemaname='public' and rowsecurity=false;` |
| PL5 | Attacker test: anon key, no session, every table | 10 | `curl -s "https://<project>.supabase.co/rest/v1/<table>?select=*" -H "apikey: <ANON_KEY>"` — expect `[]` or 401 on every table |
| PL6 | Every route/action has auth + ownership + zod | = N7 | manual-verify |
| PL7 | AI endpoints: auth, rate limit, `max_tokens`, spend alert, kill switch | = N10 | manual-verify |
| PL8 | Forms have captcha + consent logging + privacy link | = N8 | manual-verify |
| PL9 | No pre-consent pixels, session replay, or chat recording | 10 | `grep -rInE -e 'gtag\(' -e 'fbq\(' -e 'googletagmanager' -e 'posthog' -e 'hotjar' -e 'clarity' -e 'segment' --exclude-dir=node_modules .` then verify each fires only after consent |
| PL10 | Privacy policy + ToS live and accurate; unsubscribe works | 10 | `curl -s -o /dev/null -w '%{http_code}\n' https://<site>/privacy https://<site>/terms` + read both against the actual stack |
| PL11 | Webhooks signature-verified | 10 | `grep -rInE -e 'constructEvent' -e 'timingSafeEqual' -e 'createHmac' --exclude-dir=node_modules .` — every inbound webhook route must appear |
| PL12 | Backups restorable; breach plan exists | 10 | manual-verify (date of last successful test restore; blank = fail) |
| PL13 | Supabase Security Advisor clean | 10 | manual-verify (Supabase dashboard → Advisors) |
| PL14 | Admin/debug route sweep — no unauthenticated internal routes in prod | 10 | `for p in admin debug api/debug api/admin .env .git/config; do curl -s -o /dev/null -w "%{http_code} /$p\n" https://<site>/$p; done` |
| PL15 | CORS allowlist verified, no wildcard | 10 | `script` — `grep -rInE -e 'Access-Control-Allow-Origin' -e "origin:\s*['\"]\*" -e 'cors\(\)' --exclude-dir=node_modules .` |
| PL16 | Uploads validated (type + size), stored outside the web root | 10 | `grep -rInE -e 'multipart' -e 'formData\(\)' -e 'upload' --exclude-dir=node_modules app lib` then manual-verify caps |
| PL17 | ADA basics pass: alt text, contrast, keyboard nav, labels, focus states | 10 | axe or Lighthouse run (primary) + manual-verify keyboard nav. Quick alt-text sweep (POSIX ERE, two passes — `grep -E` has no lookahead): `grep -rInE '<img[^>]*>' --exclude-dir=node_modules . \| grep -vE '<img[^>]*alt='` |
| PL18 | User-facing chatbot has a crisis/self-harm response path | 10 | manual-verify |

### Layer A — Secrets and keys

| ID | Item | Weight | Automation hint |
|---|---|---|---|
| A1 | Env vars only; dev secrets file, prod platform env manager; never hardcoded or committed | = N1 | `script` (PL1.2) |
| A2 | Fail-closed boot check for required secrets | = N9 | `grep -rInE -e 'process\.exit\(1\)' -e 'FATAL' lib scripts` |
| A3 | Scoped keys with expiry where offered; separate keys per environment and per client | 3 | manual-verify (provider dashboards) |
| A4 | Rotate anything that ever touched a bundle, log, or transcript | 3 | manual-verify (rotation dates) |
| A5 | Never return secret-bearing columns from an API; return a `hasX` boolean | 3 | `grep -rInE -e 'select\(.\*.\)' -e "\.select\('\*'\)" --exclude-dir=node_modules app lib` |

### Layer B — Database (Supabase/Postgres)

| ID | Item | Weight | Automation hint |
|---|---|---|---|
| B1 | RLS enabled on every exposed table | = N3 | SQL (PL4) |
| B2 | Policies use `(select auth.uid())`, never `auth.jwt() -> 'user_metadata'` (user-editable) | 3 | `grep -rIn "user_metadata" supabase/` and `select policyname, qual from pg_policies where schemaname='public';` |
| B3 | Writes get `WITH CHECK`, not just `USING`; every `USING (true)` audited | 3 | `select policyname, cmd, qual, with_check from pg_policies where schemaname='public';` |
| B4 | SECURITY DEFINER functions out of exposed schemas; views over RLS tables get `security_invoker = true` | 3 | `select proname from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and prosecdef;` |
| B5 | Storage buckets private; signed URLs ≤ 15 min for sensitive files; RLS on `storage.objects` | 3 | `select id, public from storage.buckets;` + `grep -rIn 'createSignedUrl' --exclude-dir=node_modules .` |
| B6 | Supabase Security Advisor clean = launch requirement | = PL13 | manual-verify |
| B7 | SSL enforced | 3 | manual-verify (Supabase → Settings → Database → Enforce SSL) |
| B8 | MFA on the Supabase account | 3 | manual-verify |
| B9 | Backups/PITR on and a restore actually tested | = PL12 | manual-verify |
| B10 | Stored third-party credentials encrypted at rest (AES-256-GCM, code-patterns) | 3 | `grep -rInE -e 'createCipheriv' -e 'aes-256-gcm' --exclude-dir=node_modules .` |
| B11 | Attacker test: anon-key curl on every table returns no rows | = PL5 | curl (PL5) |

### Layer C — Endpoints, auth, webhooks

| ID | Item | Weight | Automation hint |
|---|---|---|---|
| C1 | Session re-checked inside every route/action/page; resource ownership checked per row | = N7 | manual-verify |
| C2 | zod validation on every input; length caps; generic 4xx/5xx messages | 3 | `grep -rLn 'zod' --include='route.ts' app` (routes with no zod import) |
| C3 | Mass assignment: allowlist exact updatable fields (`.pick()`), never write the whole body | 3 | `grep -rInE -e 'update\(\s*body' -e 'update\(\s*req\.body' -e 'insert\(\s*body' --exclude-dir=node_modules .` |
| C4 | Prices and amounts resolved server-side from your own catalog | 3 | `grep -rInE -e 'body\.(price\|amount)' -e 'unit_amount' --exclude-dir=node_modules .` |
| C5 | Tiered rate limits by sensitivity: auth strictest → AI → forms → global | = N4 | `grep -rIn 'ratelimit' --exclude-dir=node_modules lib app` |
| C6 | Auth hardening: lockout after repeated failures, reset rate-limited and expiring, sessions invalidated on password change, uniform responses (no user enumeration), password min length + breach check | 3 | manual-verify (Supabase Auth settings + route review) |
| C7 | Session tokens in httpOnly cookies, never localStorage (native: secure storage) | 3 | `script` — `grep -rInE "(local\|session)Storage\.(set\|get)Item\(['\"][^'\"]*(token\|jwt\|auth\|session)" --exclude-dir=node_modules .` |
| C8 | CORS: explicit origin allowlist; never wildcard with credentials | = PL15 | `script` |
| C9 | CSRF tokens on state-changing routes (on top of the Origin/Host check) | 3 | `grep -rInE -e 'csrf' -e 'CSRF' --exclude-dir=node_modules .` |
| C10 | Admin/debug routes: auth required, default admin routes removed, debug endpoints stripped from prod, directory listing disabled | = PL14 | curl sweep (PL14) |
| C11 | File uploads: whitelist type and size, stored in object storage outside the web root, never executed | = PL16 | manual-verify |
| C12 | Inbound webhooks: verify signature (constructEvent / HMAC constant-time), reject unsigned, timestamp replay check | = PL11 | `grep -rInE -e 'constructEvent' -e 'timingSafeEqual' --exclude-dir=node_modules .` |
| C13 | Outbound webhooks HMAC-signed | 3 | `grep -rIn 'createHmac' --exclude-dir=node_modules .` |
| C14 | No long-lived tokens in query strings | 3 | `grep -rInE -e '\?token=' -e '&token=' -e 'searchParams\.get\("token"\)' --exclude-dir=node_modules .` |
| C15 | Security headers: CSP, HSTS, frame-ancestors | 3 | `grep -rInE -e 'Content-Security-Policy' -e 'Strict-Transport-Security' -e 'frame-ancestors' next.config.* middleware.* server.*` |
| C16 | Origin/Host check on state-changing handlers | 3 | `grep -rInE -e "headers\(\)\.get\(['\"]origin" -e 'req\.headers\.origin' --exclude-dir=node_modules .` |
| C17 | Edge protection: WAF in front, IP-block capability ready BEFORE launch night, Turnstile over reCAPTCHA | 3 | manual-verify (Cloudflare/Vercel dashboard) |
| C18 | Framework patched: React 19.2.1+, Next 14.2.35 / 15.5.9 / 16.0.10+ lines | 3 | `npm ls next react --depth=0` |

### Layer D — AI / LLM / agents

| ID | Item | Weight | Automation hint |
|---|---|---|---|
| D1 | Server-side proxy route only; authenticated before generation | = N1 | `grep -rInE -e '@anthropic-ai/sdk' -e "from ['\"]openai" --exclude-dir=node_modules components app` — any hit in a client component is a fail |
| D2 | Untrusted content delimited as data; user content never in system-prompt position | = N6 | `grep -rInE -e 'system:' -e "role: ['\"]system" --exclude-dir=node_modules .` then read each |
| D3 | Output sanitized before render; `javascript:` URLs and remote-image exfil blocked in rendered markdown | 3 | `script` — `grep -rInE -e 'dangerouslySetInnerHTML' -e '\.innerHTML\s*=' -e 'v-html' --exclude-dir=node_modules .`; a hit clears only if every site is wrapped in rehype-sanitize/DOMPurify |
| D4 | Tools: narrow typed schemas (IDs and enums, not free-form SQL/shell), read-only by default, deny-by-default allowlist, every invocation logged | 3 | `grep -rInE -e 'tools:' -e 'input_schema' --exclude-dir=node_modules .` then read each schema |
| D5 | Confused deputy: tool implementations re-check the acting USER's permissions; DB via the user's JWT (RLS), not service_role | 3 | `grep -rIn 'SERVICE_ROLE' --exclude-dir=node_modules .` — any hit inside a tool implementation is a fail |
| D6 | Human confirmation for irreversible actions (send, delete, pay, CRM writes) | 3 | manual-verify |
| D7 | User-facing chatbots: crisis/self-harm response path required | = PL18 | manual-verify |
| D8 | Privacy policy discloses AI processing | 3 | manual-verify (read the policy) |
| D9 | RAG/vector stores scoped per tenant | 3 | `grep -rInE -e 'match_documents' -e 'embedding' supabase/ lib/` — check for a tenant predicate |
| D10 | Cost controls per Non-Negotiable 10 | = N10 | `grep -rInE -e 'max_tokens' -e 'AI_DISABLED' --exclude-dir=node_modules .` |

### Layer E — Lead capture, email, SMS

| ID | Item | Weight | Automation hint |
|---|---|---|---|
| E1 | Forms: honeypot + Turnstile/reCAPTCHA + server-side validation + per-IP rate limit | 3 | `grep -rInE -e 'turnstile' -e 'recaptcha' -e 'honeypot' --exclude-dir=node_modules .` |
| E2 | Verify email (syntax + MX) before injecting into GHL/CRM; double opt-in for EU traffic | 3 | `grep -rInE -e 'resolveMx' -e 'z\.string\(\)\.email' --exclude-dir=node_modules .` |
| E3 | Never reflect form input unescaped anywhere (including CRM views and email templates) | 3 | manual-verify (see D3 hits) |
| E4 | CAN-SPAM: truthful from/subject, postal address, unsubscribe honored within 10 business days | 3 | `grep -rInE -e 'unsubscribe' -e 'postal' --exclude-dir=node_modules .` + manual-verify a live send |
| E5 | SMS/TCPA: prior express written consent, unchecked box, named sender, "not a condition of purchase", STOP/HELP language, consent record logged | 3 | manual-verify (consent copy + logged record) |
| E6 | GHL: least-privilege accounts, add-only non-destructive writes, no bulk PII exports | 3 | manual-verify |
| E7 | PII minimization: collect only what will be used; never DOB/SSN; scheduled purge of stale leads; documented deletion path across CRM + DB + email tool (30-45 days) | 3 | `grep -rInE -e 'dob' -e 'date_of_birth' -e 'ssn' --exclude-dir=node_modules .` + manual-verify the purge job |

### Layer F — Legal pages and tracking

| ID | Item | Weight | Automation hint |
|---|---|---|---|
| F1 | Privacy policy matching the ACTUAL stack (pixels, replay, AI processing, CRM listed) | = PL10 | manual-verify |
| F2 | ToS with arbitration clause + class action waiver + AI-output-may-be-inaccurate disclaimer | 3 | `grep -rInE -e 'arbitration' -e 'class action' -e 'may be inaccurate' app/terms public/terms*` |
| F3 | Pixels, session replay, chat recording do NOT fire before consent for CA/EU visitors; chat widgets show a recorded/shared notice before the first message | = PL9 | grep (PL9) + network-tab verify pre-consent |
| F4 | Video embeds + Meta pixel together = VPPA exposure; health-adjacent pages get NO pixels | 3 | `grep -rInE -e 'youtube.com/embed' -e 'vimeo' -e 'fbq\(' --exclude-dir=node_modules .` |
| F5 | Any face/voice/fingerprint AI feature: BIPA written consent + retention policy first | 3 | manual-verify |
| F6 | One-page breach plan exists | = PL12 | manual-verify |
| F7 | DPAs accepted with every processor holding PII; processor list kept | 3 | manual-verify |
| F8 | ADA/WCAG 2.1 AA basics + an accessibility statement page (an overlay widget alone is not a defense) | = PL17 | axe/Lighthouse (PL17) |
| F9 | Testimonials real and substantiated | 3 | manual-verify |
| F10 | Retention promises enforced — promised deletions actually purge from storage | 3 | manual-verify (run the purge, list the bucket) |

### Layer G — Payments and subscriptions (FTC)

| ID | Item | Weight | Automation hint |
|---|---|---|---|
| G1 | Auto-renewal terms disclosed on the SAME screen as the buy button | 3 | manual-verify (screenshot the checkout screen) |
| G2 | Cancellation as easy as signup (click-to-cancel) | 3 | manual-verify (walk the cancel flow) |
| G3 | Free trials: reminder before conversion; dispute rate watched (over 1% freezes the merchant account) | 3 | manual-verify (Stripe dashboard) |
| G4 | Mobile apps: subscriptions via Apple/Google IAP, no bypassing | 1 | manual-verify |
| G5 | Business runs under the LLC, not personally | 1 | manual-verify |

### Layer H — Supply chain and infra

| ID | Item | Weight | Automation hint |
|---|---|---|---|
| H1 | Lockfile committed; `npm ci` in CI; `npm audit` no critical/high at ship time | = PL3 | `script` + `git ls-files \| grep -E 'package-lock.json\|pnpm-lock.yaml\|yarn.lock'` |
| H2 | Dependabot/Renovate with review, never auto-merge; wait a few days on brand-new package versions | 3 | `ls .github/dependabot.yml renovate.json 2>/dev/null` |
| H3 | MFA on GitHub, npm, Supabase, Vercel, GHL, DO | 3 | manual-verify |
| H4 | gitleaks/trufflehog run before open-sourcing any repo | 1 | `gitleaks detect --no-git -s .` (if installed) |
| H5 | Log auth events, admin actions, tool calls, webhook receipts; Sentry or equivalent | 3 | `grep -rInE -e 'Sentry' -e 'console\.error' --exclude-dir=node_modules lib app` |
| H6 | Backups automated AND a restore actually tested | = PL12 | manual-verify |

### Vercel blueprint — V

Sources: `references/vercel-blueprint.md`. Architecture A = public lead magnet, B = member-gated tool, Platform = Vercel project settings, Gate = that file's own gate section (Blocker).

| ID | Item | Source | Weight | Automation hint |
|---|---|---|---|---|
| V1 | One page + exactly ONE capture route; no other write path exists | A | 3 | `ls app/api/**/route.ts` — count POST handlers |
| V2 | zod on every field with `.max()` caps; `resource` is a `z.enum` over the asset allowlist, never free-form `z.string()` | A | 3 | `grep -rIn 'z.enum' app/api` |
| V3 | Honeypot field whose fake success is BYTE-IDENTICAL to the real response | A | 3 | manual-verify (diff both response bodies) |
| V4 | Cloudflare Turnstile verified server-side | A | 3 | `grep -rIn 'challenges.cloudflare.com/turnstile' app lib` |
| V5 | Per-IP rate limit that FAILS CLOSED (store outage = 429, never null-through) | A | 3 | `grep -rIn 'rateLimitClosed' lib app` |
| V6 | Consent checkbox unchecked by default; consent record logged: timestamp, IP, versioned language, form URL | A | 3 | `grep -rInE -e 'consent_at' -e 'consent_ip' -e 'consent_text' app lib supabase` |
| V7 | CRM forward server-side only; webhook URL is a server env var (never in the bundle) | A | 3 | `grep -rIn 'NEXT_PUBLIC_.*WEBHOOK' .` — any hit is a fail |
| V8 | Generic error responses; details to logs only | A | 3 | `grep -rInE 'NextResponse.json\(\s*\{\s*error' app/api` |
| V9 | supabase-js `{ error }` checked before the asset or the CRM forward (it does NOT throw) | A | 3 | `grep -rInE -e 'await admin\.from' -e '\.insert\(' app/api` then read each for an error branch |
| V10 | Deliverable never sits public next to index.html; served via ≤15-min signed URL from a PRIVATE bucket, or a single-use tokenized link | A | 3 | `ls public/*.pdf` — any hit is a fail |
| V11 | `resource` maps to a server-side allowlist of asset ids; never sign a caller-supplied path | A | 3 | `grep -rIn 'ASSET_MAP' lib` |
| V12 | URL params may PREFILL the form but NEVER auto-submit it | A | 3 | `grep -rInE -e 'useEffect' -e 'searchParams' app` then verify no auto-POST |
| V13 | Supabase magic-link auth; never a hand-rolled auth system | B | 3 | `grep -rIn 'signInWithOtp' lib app` |
| V14 | Middleware gates by an EXPLICIT `PUBLIC_PATHS` allowlist; every page, route, and action re-checks the session itself | B | 3 | `grep -rIn 'PUBLIC_PATHS' middleware.ts` |
| V15 | ONE access-authority module; `isAllowed()` returns false on any lookup error (fail CLOSED); no other file makes access decisions | B | 3 | `grep -rIn 'isAllowed' --exclude-dir=node_modules .` — callers only, one definition |
| V16 | `isAllowed` runs BEFORE the magic link is sent; link endpoint rate-limited per IP AND per email | B | 3 | `grep -rInE -e 'isAllowed' -e 'signInWithOtp' app/api` — order matters |
| V17 | CRM member-sync webhook guards itself: shared secret AND HMAC constant-time compare + replay window; unsigned rejected; grants/revokes are upserts, never deletes | B | 3 | `grep -rInE -e 'timingSafeEqual' -e 'upsert' app/api` |
| V18 | No public/anon RLS policies on any table (RLS itself = N3); service_role confined to a `server-only` module | B | 3 | `grep -rIn 'server-only' lib` + `select policyname, roles, qual from pg_policies where schemaname='public';` — any policy granted to `anon`/`public` is a fail |
| V19 | Boot fails closed on missing secrets | B | = N9 | `grep -rIn 'process.exit(1)' lib` |
| V20 | Correction (a): the template's fail-OPEN limiter replaced with fail-closed on every spend-bearing route | B | 3 | `grep -rInE -e 'success: true' -e 'catch' lib/ratelimit.ts` |
| V21 | Correction (b): the template's `/api/lead` is not shipped as-is — it becomes the Architecture A route (captcha + consent + zod) | B | 3 | `grep -rIn 'turnstile' app/api/lead` |
| V22 | Correction (c): `PUBLIC_PATHS` minimized; no anonymous AI endpoints; each survivor has max_tokens, input cap, per-IP fail-closed limit, daily budget, kill switch | B | 3 | `grep -rIn 'PUBLIC_PATHS' -A 20 middleware.ts` |
| V23 | All secrets in Vercel project env settings; no secret ever carries a `NEXT_PUBLIC_` prefix | Platform | = N1 | `script` (PL2) |
| V24 | Preview environment uses separate placeholder/sandbox keys, and a sandbox CRM | Platform | 3 | manual-verify (Vercel → Settings → Environment Variables) |
| V25 | Security headers: HSTS, X-Frame-Options, nosniff, Referrer-Policy in `next.config.js`; CSP with a per-request nonce in `middleware.ts`; no `'unsafe-inline'` in `script-src` | Platform | 3 | `grep -rInE -e 'Strict-Transport-Security' -e 'nonce' -e 'unsafe-inline' next.config.* middleware.*` |
| V26 | Framework patched (Next 14.2.35 / 15.5.9 / 16.0.10+, React 19.2.1+) — dependency audit is PL3 | Platform | = C18 | `npm ls next react --depth=0` |
| V27 | Vercel WAF / Attack Challenge Mode enabled (at minimum launch week and traffic spikes) | Platform | 1 | manual-verify |
| V28 | Log drain configured capturing auth events, 429s, webhook receipts, AI spend | Platform | 3 | manual-verify |
| V29 | Custom domain, HTTPS only; no production traffic on `*.vercel.app`; deployment protection on previews | Platform | 3 | `curl -sI https://<site> \| head -1` + manual-verify domain settings |
| V30 | Bundle grep: no secrets compiled into client output | Gate | 10 | `grep -rE -e 'sk-ant-' -e 'sk-[A-Za-z0-9]{20}' -e 'service_role' -e 'whsec_' -e 'TURNSTILE_SECRET' .next/static .vercel/output` |
| V31 | Anon hammer: the capture route must 429 | Gate | 10 | `for i in $(seq 1 30); do curl -s -o /dev/null -w "%{http_code} " -X POST https://<site>/api/capture-lead -H 'content-type: application/json' -d '{"email":"a@b.co"}'; done` |
| V32 | Signed-URL expiry enforced (re-fetch past expiry returns 400/403) | Gate | 10 | `sleep 960 && curl -s -o /dev/null -w "%{http_code}\n" "<signed-url>"` |
| V33 | Public-asset probe: the deliverable is not guessable | Gate | 10 | `for p in guide.pdf lead-magnet.pdf assets/guide.pdf; do curl -s -o /dev/null -w "%{http_code} /$p\n" "https://<site>/$p"; done` |
| V34 | Preview-env leak: preview bundle greps clean, capture route writes to sandbox CRM only, deployment protection on | Gate | 10 | manual-verify (curl the preview + V30 grep against it) |
| V35 | Member gate: protected API with no cookie = 401/redirect; a magic-link request for a non-member sends NOTHING | Gate | 10 | `curl -s -o /dev/null -w "%{http_code}\n" https://<site>/api/<protected-route>` |
| V36 | Auto-submit absence: `?email=` prefills and ZERO POSTs fire before a human click | Gate | 10 | manual-verify (load with `?email=test@example.com`, watch the network tab) |
| V37 | Kill switch tested: `AI_DISABLED=1` → every AI route returns 503 within one deploy cycle | Gate | 10 | manual-verify (flip it, redeploy, curl, flip back) |

### DigitalOcean blueprint — O

Sources: `references/digitalocean-blueprint.md`. Path 1 = App Platform (prefer), Path 2 = Droplet, App = both paths, Gate = that file's own gate section (Blocker). On Path 1, O6-O15 are N/A (the platform absorbs them) and Gate items O22, O25, O26, O27 pass by construction — mark them N/A, not pass, unless independently verified.

| ID | Item | Source | Weight | Automation hint |
|---|---|---|---|---|
| O1 | Deploy from GitHub, auto-deploy on merge to the production branch ONLY; no manual upload path exists | Path 1 | 3 | `doctl apps spec get <app-id>` |
| O2 | Env vars set with `type: SECRET` in the dashboard or app spec; never in the repo | Path 1 | 3 | `grep -rIn 'type: SECRET' .do/` + `script` (PL1.1) |
| O3 | Managed TLS on the app domain (auto-provisioned, auto-renewed) | Path 1 | 1 | `curl -sI https://<domain> \| head -1` |
| O4 | Health check on a route that proves the app booted WITH its secrets | Path 1 | 3 | `grep -rIn 'health_check' .do/` |
| O5 | Alerts on DEPLOYMENT_FAILED and DOMAIN_FAILED, delivered where a human reads them | Path 1 | 1 | manual-verify |
| O6 | Non-root deploy user, SSH keys only: `PasswordAuthentication no`, `PermitRootLogin no` | Path 2 | 3 | `ssh deploy@<ip> 'sudo sshd -T \| grep -E "permitrootlogin\|passwordauthentication"'` |
| O7 | UFW default-deny, 22/80/443 only | Path 2 | 3 | `ssh deploy@<ip> 'sudo ufw status verbose'` |
| O8 | fail2ban running on sshd | Path 2 | 3 | `ssh deploy@<ip> 'sudo fail2ban-client status sshd'` |
| O9 | Reverse proxy (Caddy or nginx+certbot) in front of Node; app binds `127.0.0.1` only; no plain-HTTP bare-IP serving | Path 2 | 3 | `ssh deploy@<ip> 'sudo ss -lntp'` |
| O10 | systemd unit hardened: non-root `User`, `NoNewPrivileges`, `ProtectSystem=full`, `ProtectHome`, `PrivateTmp` | Path 2 | 3 | `ssh deploy@<ip> 'systemctl show app -p NoNewPrivileges,ProtectSystem,ProtectHome,PrivateTmp'` |
| O11 | `.env` owned by the deploy user, `chmod 600`, never in git | Path 2 | 3 | `ssh deploy@<ip> 'stat -c "%a %U" /opt/app/.env'` |
| O12 | unattended-upgrades enabled | Path 2 | 3 | `ssh deploy@<ip> 'systemctl is-enabled unattended-upgrades'` |
| O13 | DO Cloud Firewall attached with the same 22/80/443 rules | Path 2 | 3 | `doctl compute firewall list` |
| O14 | Weekly snapshots or DO Backups enabled AND one restore actually tested | Path 2 | 3 | `doctl compute droplet-action list` + manual-verify the restore date |
| O15 | Deploy via CI or a non-root rsync script; sudoers limited to `systemctl restart app` | Path 2 | 3 | `grep -rIn 'root@' deploy.sh scripts/` — any hit is a fail |
| O16 | Fail-closed boot on every required secret; `exit(1)`, never auto-generate | App | = N9 | `grep -rInE -e 'process.exit(1)' -e 'randomBytes' lib` |
| O17 | helmet WITH CSP enabled; a real policy, no `unsafe-inline` in `script-src`, per-request nonce | App | 3 | `grep -rInE -e 'helmet\(' -e 'contentSecurityPolicy' --exclude-dir=node_modules .` |
| O18 | CORS allowlist from `ALLOWED_ORIGINS`; never `*` alongside credentials | App | = PL15 | `script` |
| O19 | Tiered rate limits actually ENFORCED (computed-but-never-applied does not count) | App | = N4 | `grep -rIn 'limiter' --exclude-dir=node_modules .` then confirm each is applied |
| O20 | Parameterized SQL everywhere (prepared statements) | App | 3 | `grep -rInE -e 'query\(.*\+' -e 'query\(`.*\$\{' --exclude-dir=node_modules .` |
| O21 | No JWT in query strings; SSE/WebSockets authenticate with a short-lived signed ticket or a cookie | App | 3 | `grep -rInE -e '\?token=' -e 'EventSource\(' --exclude-dir=node_modules .` |
| O22 | Root SSH login FAILS | Gate | 10 | `ssh -o BatchMode=yes -o ConnectTimeout=5 root@<ip> true` — success = blocker |
| O23 | Full-range port scan shows only 22/80/443 | Gate | 10 | `nmap -Pn -p- --min-rate 1000 <ip>` |
| O24 | HTTP redirects to HTTPS | Gate | 10 | `curl -sI http://<domain> \| grep -qi '^location: https://'` |
| O25 | `.env` perms and owner print `600 deploy` | Gate | 10 | `ssh deploy@<ip> 'stat -c "%a %U" /opt/app/.env'` |
| O26 | systemd hardening flags all present | Gate | 10 | `ssh deploy@<ip> 'systemctl show app -p NoNewPrivileges,ProtectSystem,ProtectHome,PrivateTmp'` |
| O27 | App port unreachable externally | Gate | 10 | `curl -s --max-time 5 http://<ip>:3000` — any response = blocker |
| O28 | Backup restore tested, with a date recorded (blank = fail) | Gate | 10 | manual-verify |

### Script-only static proxies — Q (Standard, 1 each)

Two checks the script runs that do not map to a numbered layer item. They are cheap signals, weighted as hygiene, and they never gate a ship on their own.

| ID | Item | Weight | Automation hint |
|---|---|---|---|
| Q1 | No dead form targets — `action="#"` or `action=""` on a form that is supposed to capture (a dead action means the capture path, and the consent record with it, does not exist) | 1 | `script` — `grep -rInE '<form[^>]*action=["'"'"']?(#\|)["'"'"']' --exclude-dir=node_modules .` |
| Q2 | No `http://` links in application code (non-localhost) — mixed content and cleartext transport | 1 | `script` — `grep -rIn 'http://' --exclude-dir=node_modules .` minus localhost/127.0.0.1/schema URLs |

---

## 3. Stack detection

Run before scoring. The point is the denominator: an item for a layer the app does not have is **N/A** and leaves the denominator entirely. Scoring an app for missing RLS when it has no database is noise.

**Procedure — 8 probes, in order:**

1. **`package.json` dependencies.** `cat package.json` (or `requirements.txt` / `go.mod` / `Gemfile`).
2. **Database.** `ls supabase/ prisma/ migrations/ db/ 2>/dev/null` + `grep -rIn -e '@supabase/supabase-js' -e 'pg' -e 'drizzle' package.json`.
3. **Platform.** `ls vercel.json .vercel/ .do/ app.yaml Dockerfile deploy.sh 2>/dev/null`.
4. **Forms.** `grep -rIn '<form' --exclude-dir=node_modules app pages public components`.
5. **AI.** `grep -rIn -e '@anthropic-ai/sdk' -e 'openai' -e '@ai-sdk/' -e 'langchain' -e 'ollama' package.json`.
6. **Payments and webhooks.** `grep -rIn -e 'stripe' -e 'paddle' -e 'lemonsqueezy' package.json` + `ls app/api/**/webhook* 2>/dev/null`.
7. **Pixels and analytics.** `grep -rIn -e 'gtag(' -e 'fbq(' -e 'googletagmanager' -e 'posthog' -e 'hotjar' -e 'clarity' -e 'segment' --exclude-dir=node_modules .`.
8. **Email and SMS senders.** `grep -rIn -e 'resend' -e 'nodemailer' -e '@sendgrid' -e 'postmark' -e 'twilio' -e 'gohighlevel' -e 'leadconnectorhq' package.json .`.

**Detection → applicable items:**

| Detection | Applies |
|---|---|
| Any code at all (always) | A, H, N1, N2, N9, PL1.1, PL1.2, PL2, PL3, Q1, Q2 |
| `supabase/` dir, `@supabase/*`, `pg`, `prisma`, `drizzle`, any `.sql` | B, N3, PL4, PL5, PL13 |
| Any API route, server action, `express`/`fastify` app | C, N7, PL6, PL14, PL15, PL16 |
| AI SDK import (`@anthropic-ai/sdk`, `openai`, `@ai-sdk/*`, `langchain`) | D, N6, N10, PL7, PL18 |
| `<form>` capturing name/email/phone | E, F, N8, PL8, PL9, PL10, PL17 |
| Email or SMS sender dependency | E (E2, E4, E5) |
| Pixel, analytics, session replay, chat widget, or video embed | F, PL9 |
| `stripe`/`paddle`/checkout code | G, C4, C12, PL11 |
| Any inbound or outbound webhook route | C12, C13, PL11 |
| User-supplied URL fetched server-side | N5 |
| Next.js on Vercel (`vercel.json`, `.vercel/`, `next` dep) | V (all) |
| `.do/`, DO app spec, Droplet, `deploy.sh` with `ssh`/`scp` | O (all; Path 1 detected → O6-O15 N/A) |

**The N/A rule.** Mark N/A only on a **strong negative**: no dependency, no directory, no matching file, confirmed by a command whose output you can paste. A layer you merely did not look at is `unverified`, not N/A — it stays in the denominator and earns zero. N/A is the only way an item leaves the denominator, and it needs evidence like everything else.

---

## 4. Three states

Every applicable item resolves to exactly one:

| State | Meaning | Points |
|---|---|---|
| **pass** | The check was RUN and its output recorded — command output, `file:line`, a dashboard screenshot, or a dated attestation for an offline check. | full weight |
| **fail** | The check was run and the condition is not met. | 0 |
| **unverified** | Not run, evidence unobtainable (no prod URL, no dashboard access), or reading the code could not settle it. | 0 |

**Unverified is not a pass.** Never round it up, never infer a pass from the absence of a bad grep hit when the item needs a positive control (a limiter that exists is not a limiter that is applied). Unverified items stay in the denominator; they cost the same points as a failure and are reported separately so the owner knows the difference between "broken" and "unknown".

---

## 5. Score and grade

```
points_applicable = sum(weight) over all items NOT marked N/A
points_earned     = sum(weight) over items marked pass
score             = round(100 * points_earned / points_applicable)

if any applicable Blocker == fail:
    score = min(score, 49)
    verdict = "DO NOT SHIP"
```

| Score | Grade | Verdict |
|---|---|---|
| 90-100 | **A** | Ship. |
| 75-89 | **B** | Ship after the minors are cleared. |
| 50-74 | **C** | Fix the majors first. Not shippable as-is. |
| < 50, or any failed Blocker | **F** | **DO NOT SHIP.** |

Notes:
- Aliased rows (`= N7`, `= PL15`, `= C18`, …) contribute zero; the canonical id carries the points. Do not count both.
- Unverified Blockers do not trigger the cap — they already earn zero. But an A grade with an unverified Blocker is not a ship recommendation. Verify it, then re-grade.
- The cap is a floor-breaker, not a floor: three failed Blockers and a pile of failed majors can score well under 49. It never rounds a bad app UP to 49.

**Worked example.** A static-ish opt-in page: applicable set is 3 Blockers, 4 Majors, 2 Standards = 30 + 12 + 2 = **44 applicable**. Verified passes: 2 Blockers, 3 Majors, 2 Standards = 20 + 9 + 2 = **31 earned**. Score = 100 × 31/44 = **70 → C, fix the majors first**. If the one failed item is the Blocker, the cap applies: **49 → F, DO NOT SHIP**.

---

## 6. Report template

Emit exactly this shape.

```markdown
# Securify Score: <app name>
<score>/100 — Grade <A|B|C|F> — <Ship | Ship after minors | Fix majors first | DO NOT SHIP>

Blockers failed: <n>   Majors failed: <n>   Standards failed: <n>   Unverified: <n>
Applicable: <points_applicable> pts across <n> items   Earned: <points_earned> pts
Stack detected: <e.g. Next.js 15 / Vercel / Supabase / Anthropic SDK / GHL webhook — no payments>
N/A layers: <e.g. G (no checkout), O (not on DigitalOcean)> — with the evidence for each
Scanned: <commit sha> at <path>   Date: <yyyy-mm-dd>

## Layer <X>: <name>   <earned>/<applicable> pts

| ID | Status | Finding |
|---|---|---|
| C7 | fail | Session token written to localStorage — lib/auth.ts:41 |
| C9 | unverified | No CSRF token found; cannot confirm the Origin check covers POST /api/lead |
| C15 | pass | CSP + HSTS set — next.config.mjs:12-28 |
| C4 | n/a | No checkout path (no stripe dep, no /api/checkout) |

<one table per applicable layer, in order: N, PL, A-H, V, O, Q>

## Top fixes by points recoverable

| # | ID(s) | Fix | Points | Effort |
|---|---|---|---|---|
| 1 | N4, PL7 | Add fail-closed per-IP limit to /api/chat and /api/lead | +20 | 30 min |
| 2 | N3, PL4 | Enable RLS on leads, sessions, members | +10 | 15 min |
| 3 | C7, C9 | Move the session token to an httpOnly cookie; add CSRF | +6 | 1 hr |

Ranked by points recoverable, ties broken by lowest effort. Blockers always sort first —
clearing every failed Blocker is what removes the cap, and nothing else moves the score
until it is gone.

## Verification log

<the exact commands run and their output, so any line can be re-run and disputed>
```

---

## 7. Read-only

The audit **changes nothing**. No edits, no `npm install`, no migrations, no dashboard toggles, no `git` writes against the target.

The handoff, per SKILL.md Step 0:
1. Deliver the report. Stop.
2. Owner approves a fix list.
3. Fixes happen on a branch (`securify/<yyyy-mm-dd>`), delegated to Opus 5 coding subagents, one agent per layer or workstream.
4. Every diff is reviewed line-by-line against the layer checklist before it merges.
5. Re-score. Merge to main only when the Pre-Launch Gate passes and no Blocker is failed or unverified.

A score is not a fix. A score is the reason someone agrees to the fix.
