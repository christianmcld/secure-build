# Securify: Vercel Blueprint — secure lead magnets and login tools

The giftable core of Securify. Stack: Vercel + Next.js + Supabase + a CRM (GoHighLevel is the worked example; any CRM slots into the same seams). Two proven shapes below — follow verbatim. Every line is a gate check, not advice. Code patterns are referenced by section number in `code-patterns.md`; the pointer is the spec.

## Architecture A: Lead magnet (public opt-in page)

Shape: one page (static HTML or a Next.js route) + ONE capture route: `/api/capture-lead`. No other write path exists. The page is fully public; the route carries the entire compensating set (SKILL.md Non-Negotiable 7: write-only + captcha + honeypot + rate limit + caps).

Route requirements — all of them, none deferred:
- zod on every field: name and email with `.max()` length caps, `resource` as a `z.enum` over the asset allowlist — never a free-form `z.string()` that later gets signed (code-patterns §9). TS types do not exist at runtime.
- Honeypot field (hidden input; any value = bot, return fake success) AND Cloudflare Turnstile verified server-side. "Fake success" means BYTE-IDENTICAL to the real response — a bot author diffs the two once, and a honeypot that returns a different shape (`{ok:true}` vs `{ok:true,url}`) is burned permanently. Honeypots stop dumb spam, not a curl loop — that is what the limiter is for.
- Per-IP rate limit that FAILS CLOSED. On any route that spends money or writes PII, a store outage returns 429, never null-through. Availability is not worth a free money printer.
- Consent checkbox unchecked by default; consent record logged: timestamp, IP, exact language shown (versioned), and form URL (Non-Negotiable 8).
- CRM forward server-side only (GHL inbound webhook or any CRM API). The webhook URL is a server env var — it never ships in the bundle, or bots fill your CRM for free.
- Generic error responses. Details go to logs, never to the caller (Non-Negotiable 9).

```ts
// app/api/capture-lead/route.ts — the ONLY lead-in path
import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { admin } from "@/lib/supabase/server";                    // service_role, server-only (code-patterns §6)
import { clientIp, rateLimitClosed } from "@/lib/ratelimit";      // code-patterns §3, fail-closed variant
import { ASSET_MAP, signedAssetUrl } from "@/lib/assets";         // server-side allowlist (defined below)
import { CONSENT_LANGUAGE_VERSION } from "@/lib/consent";         // exact wording shown, versioned

const Lead = z.object({
  name: z.string().min(1).max(80),
  email: z.string().email().max(254),
  resource: z.enum(Object.keys(ASSET_MAP) as [string, ...string[]]), // allowlist, NOT z.string()
  company: z.string().optional(),            // honeypot
  turnstileToken: z.string().max(2048),
  consentMarketing: z.boolean(),
  sourceUrl: z.string().url().max(500),
});

export async function POST(req: NextRequest) {
  const ip = clientIp(req);
  const rl = await rateLimitClosed("form", ip);   // store unreachable = 429, never null-through
  if (!rl.ok) return NextResponse.json({ error: "Too many requests" }, { status: 429 });

  const body = Lead.safeParse(await req.json().catch(() => null));
  if (!body.success) return NextResponse.json({ error: "Invalid submission" }, { status: 400 });
  // Honeypot: same response SHAPE as success, or the trap is one diff away from being identified.
  if (body.data.company) return NextResponse.json({ ok: true, url: await signedAssetUrl("decoy") });

  const cap = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ secret: process.env.TURNSTILE_SECRET, response: body.data.turnstileToken, remoteip: ip }),
  }).then((r) => r.json()).catch(() => ({ success: false }));
  if (!cap.success) return NextResponse.json({ error: "Verification failed" }, { status: 400 });

  // supabase-js v2 returns { error }; it does NOT throw. Unchecked, a failed insert means the CRM
  // gets the lead and the caller gets the asset with NO consent record — Non-Negotiables 8 and 9, both.
  const { error } = await admin.from("leads").insert({
    name: body.data.name, email: body.data.email.toLowerCase(), resource: body.data.resource,
    consent_marketing: body.data.consentMarketing === true, // checkbox unchecked by default in the UI
    consent_at: new Date().toISOString(), consent_ip: ip,
    consent_text: CONSENT_LANGUAGE_VERSION,                 // exact wording shown, versioned
    source_url: body.data.sourceUrl,
  });
  if (error) {
    console.error("[leads] insert failed:", error);         // details to logs, generic message out
    return NextResponse.json({ error: "Something went wrong" }, { status: 500 });
  }

  // CRM forward — server-side only, and only once the consent row exists.
  // GHL inbound webhook here; swap in any CRM's API.
  await fetch(process.env.CRM_LEAD_WEBHOOK_URL!, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: body.data.email, name: body.data.name, tag: `magnet-${body.data.resource}` }),
  }).catch((e) => console.error("[crm] forward failed:", e)); // lead is saved; retry CRM offline

  const url = await signedAssetUrl(body.data.resource); // allowlisted id -> object path, never a caller path
  return NextResponse.json({ ok: true, url });
}
```

```ts
// lib/assets.ts — the allowlist IS the control. A caller-supplied string never reaches storage.
export const ASSET_MAP = {
  "guide-a": "magnets/guide-a-v3.pdf",
  "guide-b": "magnets/guide-b-v1.pdf",
  decoy:     "magnets/decoy.pdf",        // honeypot path, so both responses carry a real URL
} as const;

export async function signedAssetUrl(resource: keyof typeof ASSET_MAP): Promise<string> {
  const objectPath = ASSET_MAP[resource];
  if (!objectPath) throw new Error("unknown resource"); // defense in depth behind the zod enum
  const { data, error } = await admin.storage.from("magnets").createSignedUrl(objectPath, 900); // 15 min
  if (error || !data) throw error ?? new Error("sign failed");
  return data.signedUrl;
}
```

Gated asset delivery — the part everyone skips:
- The PDF/deliverable NEVER sits publicly next to index.html. `/guide.pdf` gets scraped, hotlinked, and shared day one; the opt-in becomes decorative and the consent record covers nobody who has the file.
- Deliver via a short-lived signed URL from a PRIVATE Supabase storage bucket, expiry 15 minutes or less (SKILL.md layer B), returned by the route above — or via a tokenized link in the delivery email whose token is single-use or short-lived and verified server-side.
- The `resource` field maps to a server-side allowlist of asset ids. Never sign a caller-supplied path (path traversal into the bucket).
- URL params may PREFILL the form (`?email=`) but NEVER auto-submit it. Auto-submit fabricates a consent record the person never gave and hands bots a one-GET capture loop.

## Architecture B: Login tool (member-gated micro-app)

Codifies `fieldwork-tool-template` (the proven precedent), with its three known gaps fixed as hard requirements.

The pattern:
- Supabase magic-link auth. Never build your own auth (Non-Negotiable 7).
- Middleware gates by an EXPLICIT `PUBLIC_PATHS` allowlist — everything not listed requires a session. Middleware is optimistic UX only (CVE-2025-29927 middleware bypass): every page, route handler, and server action re-checks the session itself, per code-patterns §11.
- ONE access-authority module (the `lib/access.ts` shape): `isAllowed(email)` checks a CRM-synced `members` allowlist namespaced by `tool_id` (`'*'` = all-access). Any lookup error returns false — fail CLOSED. No other file makes access decisions.
- `isAllowed` runs BEFORE the magic link is sent. A non-member never receives a login email; the link request endpoint is also rate limited per IP and per email (auth tier, code-patterns §3).
- CRM member-sync webhook (`/api/<crm>/member-sync`) is unauthenticated by necessity, so it guards itself: shared secret AND HMAC signature with constant-time compare + replay window (code-patterns §7). Reject unsigned outright. Grant/revoke writes are upserts keyed on (email, tool_id) — never delete history.
- Every table: RLS enabled with NO public policies (the fieldwork `0001_init.sql` pattern). The anon key returns zero rows on every table; all reads go through server code holding service_role, which lives ONLY in a `server-only` module (code-patterns §6).
- Boot fails closed on missing secrets (code-patterns §1).

Required corrections to the template — hard requirements, not suggestions:
- (a) The template's `lib/ratelimit.ts` fails OPEN on store error ("availability over strictness"), and so does bare `@upstash/ratelimit` — its `timeout` option resolves `success: true`. On spend-bearing routes (AI, email send, CRM writes) it MUST fail closed: store unreachable = 429. Use `rateLimitClosed` (code-patterns §3). Fail-open is acceptable only on routes that spend nothing and write nothing.
- (b) The template's `/api/lead` has no captcha, no consent logging, no zod. Do not ship it. The lead route IS the Architecture A route above — same file, same requirements, even inside a gated tool.
- (c) The template's PUBLIC_PATHS exposes AI endpoints anonymously (`/api/chat/stream`, `/api/scrape`, `/api/audit`, `/api/punctuate`, ...). Every anonymous AI endpoint is a free money printer. Minimize the list to the ones a lead magnet genuinely needs; each survivor gets max_tokens, an input length cap, a per-IP limit (fail closed), a daily budget, and the kill-switch env flag (Non-Negotiable 10, code-patterns §4). Everything else moves behind the session.

## Vercel platform checklist

- All secrets in Vercel project env settings — never in code, never in git (SKILL.md Non-Negotiable 2). Server-side names only: no secret carries a `NEXT_PUBLIC_` prefix, ever. The prefix IS the bundle.
- Preview environment gets separate placeholder/sandbox keys. Preview deploys are public URLs on `*.vercel.app`; a scraped preview bundle leaks whatever keys the preview env holds, and a preview pointed at the production CRM writes junk into it.
- Security headers: HSTS, X-Frame-Options, nosniff, Referrer-Policy in `next.config.js`; the CSP in `middleware.ts` with a per-request nonce, allowing the Turnstile challenge origin (code-patterns §10, verbatim). No `'unsafe-inline'` in `script-src`.
- Framework patched: Next.js 14.2.35 / 15.5.9 / 16.0.10+ lines, React 19.2.1+ (2025 RCE and CVE-2025-29927 middleware-bypass fixes). `npm audit --audit-level=high` clean.
- Vercel WAF / Attack Challenge Mode enabled where the plan allows; at minimum enable it during launch week and any traffic spike.
- Log drain configured (or Vercel logs retained) capturing auth events, 429s, webhook receipts, and AI spend logs — layer H. If you cannot see the abuse, it is still happening.
- Custom domain, HTTPS only. No production traffic served from `*.vercel.app`; deployment protection on preview URLs where the plan allows.

## Gate (Vercel)

Platform-specific blockers. Run against the PRODUCTION deployment, then feed into the main Pre-Launch Gate (SKILL.md Step 3). Any hit = blocker.

```bash
# 1. Bundle grep — no secrets compiled into client output
grep -rE 'sk-ant-|sk-[A-Za-z0-9]{20}|service_role|whsec_|TURNSTILE_SECRET' .next/static .vercel/output 2>/dev/null && echo "BLOCKER: secret in bundle"
# 2. Anon hammer — capture route must 429 (with Turnstile/honeypot noise, expect 400s then 429; NEVER seeing 429 = blocker)
for i in $(seq 1 30); do curl -s -o /dev/null -w "%{http_code} " -X POST https://<site>/api/capture-lead -H 'content-type: application/json' -d '{"email":"a@b.co"}'; done; echo
# 3. Signed-URL expiry — capture once, save the returned URL, wait past expiry, re-fetch (expect 400/403; 200 = blocker)
sleep 960 && curl -s -o /dev/null -w "%{http_code}\n" "<signed-url-from-step-2's-real-run>"
# 4. Public-asset probe — the deliverable must not be guessable (expect 404/401 on every guess)
for p in guide.pdf lead-magnet.pdf assets/guide.pdf <real-filename>.pdf; do curl -s -o /dev/null -w "%{http_code} /$p\n" "https://<site>/$p"; done
# 5. Preview-env leak — anon-curl a preview URL; its bundle greps clean AND its capture route writes to sandbox CRM only
curl -s https://<preview>.vercel.app/ >/dev/null && echo "manually verify: placeholder keys, sandbox CRM, deployment protection"
# 6. Member gate — protected API with no cookie = 401/redirect; magic-link request for a non-member sends NOTHING
curl -s -o /dev/null -w "%{http_code}\n" https://<site>/api/<protected-route>
```

- 7. Auto-submit absence: load the opt-in page with `?email=test@example.com` — the field prefills, and the network tab shows ZERO POSTs to `/api/capture-lead` before a human click. Any request = blocker.
- 8. Kill switch: flip `AI_DISABLED=1` in Vercel env, redeploy — every AI route returns 503 within one deploy cycle. Then flip it back. If you have never tested the kill switch, you do not have one.
