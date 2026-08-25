# Securify: Compliance and Legal Reference

The "don't get sued or fined" half of the skill. Current as of mid-2026. This is operating guidance, not legal advice; for real exposure (health data, biometrics, big lists) an hour with actual counsel is worth it.

## Email (CAN-SPAM)

Every commercial email must have:
- Accurate From/Reply-To and a truthful subject line
- A physical postal address in the footer
- A working one-click unsubscribe, honored within 10 business days, with no fee and no login required
- Penalties run roughly $53k PER EMAIL, so list hygiene matters

Delivering a lead magnet is transactional; the nurture sequence after it is commercial. Disclose at capture that they are also joining the list (see consent bundling below).

## SMS (TCPA): the highest-risk channel

$500-1,500 per text, uncapped class actions, professional plaintiffs. Do not add SMS to a funnel casually.

Requirements for marketing SMS:
- Prior Express Written Consent: an UNCHECKED checkbox the user actively ticks
- Disclosure names exactly WHO will text them (one seller per consent; never "and our marketing partners")
- "Consent is not a condition of purchase" language
- "Msg & data rates may apply", message frequency, STOP to opt out, HELP for help
- Log the consent record: timestamp, IP, form URL, exact language shown (versioned)
- Honor revocation arriving through ANY reasonable channel within 10 business days; one confirmation text is allowed
- Quiet hours: 8am-9pm recipient local time

## GDPR / CCPA for lead capture

- Delivering the PDF and enrolling in marketing are TWO purposes; disclose both at capture, and for EU traffic keep marketing consent separate and unbundled (plus double opt-in)
- Privacy policy linked at the point of collection, listing: categories collected, purposes, every processor (GHL, Supabase, Vercel, OpenAI/Anthropic, Meta, Google), retention period, and user rights (access, deletion, opt-out of sale/share)
- CCPA/CPRA: ad pixels sharing data = "sharing"; needs a "Do Not Sell or Share My Personal Information" link, and honor GPC browser signals for California visitors
- Deletion path: a documented, tested way to purge one person from GHL + Supabase + email tool + analytics within 30-45 days
- Retention: state it and enforce it (scheduled purge of stale leads)
- GDPR ceiling is 20M EUR / 4% revenue; the realistic small-operator risk is a complaint-triggered audit, so the visible basics (consent, policy, deletion) are what matter

## The lawsuits actually hitting small operators (2024-2026)

| Trap | Exposure | Defense |
|---|---|---|
| CIPA (CA wiretap): pixels or session replay firing before consent; chat widgets routed through third-party vendors | $10k-30k demand letters; ~1,500 suits in 18 months | Consent-gate ALL non-essential tracking for CA/EU (CMP: Termly/CookieYes); chat shows "recorded/shared with our provider" notice with affirmative accept BEFORE first message; consent must precede recording (Javier v. Assurance IQ) |
| VPPA: embedded video + Meta pixel transmitting titles with identifiers | $2,500 statutory per person | No pixel on video pages, or block title/identifier transmission |
| FTC health-data (GoodRx $1.5M, BetterHelp $7.8M): pixels on health-adjacent funnels, HIPAA not required | FTC action + state AGs | Zero ad pixels on pages revealing conditions or on intake forms in health/wellness/mental-health niches |
| BIPA (IL): face/voice/fingerprint AI without written consent | $1,000-5,000 per violation | Written consent + published retention policy before any biometric feature |
| Chatbot promises (Air Canada precedent) | You are bound by what your bot tells customers | ToS disclaimer that AI output may be inaccurate; bot scope limited; log conversations |
| Fake or unsubstantiated testimonials/reviews (FTC rule) | ~$53k per fake review | Real, dated, substantiated testimonials only; disclose material connections |
| Broken retention promises: files users were told are deleted still in storage | ~$750 per user | Scheduled purge job; verify deletion happens in every store (DB row AND bucket object) |

## ADA / WCAG website accessibility

Serial plaintiffs target small-business sites; typical settlement demand is $10k-50k. Private sites are sued under ADA Title III with WCAG 2.1 AA as the de facto standard (DOJ has formalized it for state/local government).

Minimum bar, all checkable before launch:
- Alt text on every meaningful image
- 4.5:1 contrast on text
- Full keyboard navigability (tab reaches everything)
- Visible focus states
- A label on every form field
- Captions on video
- No information conveyed by color alone
- Accessible names on icon-only buttons
- Publish an accessibility statement page with a contact for reporting issues

Overlay widgets (accessiBe etc.) alone are not a defense and have drawn suits themselves; fix the underlying markup. Automated scan (Lighthouse/axe) + a keyboard-only pass before launch.

## ToS and privacy policy essentials

- Generate a baseline with Termly/Iubenda, then EDIT it to match the actual stack; a policy promising "we never share your data" while the Meta pixel fires is itself an FTC deception hook
- ToS must include: limitation of liability, acceptable use (including AI features), IP ownership, arbitration clause + class action waiver (materially blunts CIPA/VPPA class exposure), AI-inaccuracy disclaimer
- User-facing AI chatbots need a crisis/self-harm response path: hand off to crisis resources, never freewheel (~$1,000 per violation)
- Privacy policy must disclose AI processing; undisclosed AI use runs ~$8k per user in demand letters
- App stores reject missing privacy policies; every declared data point must be accurate (analytics, crash logs, location, photos)
- Trademark check before naming anything: Google + USPTO.gov search, or risk a cease-and-desist after the brand is built

## Subscriptions and billing (FTC)

- Auto-renewal terms (price, cadence, how to cancel) on the SAME screen as the buy button; violations are ~$51k per affected user
- Click-to-cancel: cancellation as easy as signup, same number of steps
- Free trial converting to paid: send a reminder before the charge
- Keep the dispute rate under 1% or the merchant account can freeze for months
- Mobile: subscriptions sold in-app must use Apple/Google IAP; bypassing is a ToS violation and they can withhold revenue

## Breach response (have this BEFORE the breach)

- All 50 states have notification laws; common windows are 30-60 days; California: 30 days to individuals, AG copy at 15 days when 500+ CA residents affected
- One-page incident plan: what counts as a breach (unauthorized access to PII), who declares it, who gets notified (affected users, state AGs, cyber insurer, counsel), and where the contact list lives
- PII minimization is the cheapest control: no phone numbers unless calling, never DOB/SSN, purge stale leads on schedule; you cannot breach what you did not store
- Cyber liability insurance (~$1M) is cheap for an agency holding client lead data; verify the policy covers privacy/wiretap claims (many exclude "invasion of privacy") and notification costs
- A short written security policy aligned to NIST CSF earns breach-suit safe harbor in several states and closes enterprise-client questionnaires faster

## Processor hygiene

- Accept/sign DPAs with every processor that touches PII: Supabase, Vercel, OpenAI, Anthropic, Google, Meta, GHL, Resend/Mailgun
- Keep a one-file processor inventory (who, what data, DPA date)
- Document model-provider retention: API traffic to OpenAI/Anthropic is not used for training by default; say so in the privacy policy where AI processing is disclosed
- Client work: separate Supabase projects and separate keys per client; client CRM data never mingles with your own marketing audiences
