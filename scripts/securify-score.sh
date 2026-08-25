#!/usr/bin/env bash
# securify-score.sh — the automatable subset of the Securify Score.
#
# Usage:  bash securify-score.sh <target-directory>
#
# Emits ONE line per check, using the item IDs in references/securify-score.md:
#   PASS <id> <detail>
#   FAIL <id> <detail>
#   SKIP <id> <reason>
# Lines beginning with "#" are context, not checks.
#
# READ-ONLY. This script never writes to the target. It runs no installs,
# no migrations, no git writes. Dependencies: git, grep, npm (npm optional).
#
# Exit: 0 = no FAIL lines. 1 = at least one FAIL. 2 = usage error.
#
# This is the floor, not the score. The remaining registry items are
# manual-verify; the agent resolves them read-only before computing 0-100.

set -uo pipefail

# ---------------------------------------------------------------- setup ----

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
  printf 'usage: %s <target-directory>\n' "$0" >&2
  exit 2
fi
if [ ! -d "$TARGET" ]; then
  printf 'error: not a directory: %s\n' "$TARGET" >&2
  exit 2
fi
TARGET="$(cd "$TARGET" && pwd)"

# Resolve a real grep binary: an interactive shell may alias/wrap `grep`.
GREP="grep"
[ -x /usr/bin/grep ] && GREP="/usr/bin/grep"

PASSN=0; FAILN=0; SKIPN=0

EXC=(
  --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=.next
  --exclude-dir=dist --exclude-dir=build --exclude-dir=out
  --exclude-dir=.vercel --exclude-dir=.turbo --exclude-dir=vendor
  --exclude-dir=coverage --exclude-dir=.venv --exclude-dir=__pycache__
)
# quoted: zsh would otherwise try to glob the *.ext patterns
EXCF=(
  --exclude=package-lock.json --exclude=yarn.lock --exclude=pnpm-lock.yaml
  '--exclude=*.map' '--exclude=*.tsbuildinfo' '--exclude=*.lock'
)

pass() { printf 'PASS %s %s\n' "$1" "$2"; PASSN=$((PASSN + 1)); }
fail() { printf 'FAIL %s %s\n' "$1" "$2"; FAILN=$((FAILN + 1)); }
skip() { printf 'SKIP %s %s\n' "$1" "$2"; SKIPN=$((SKIPN + 1)); }

# count non-empty lines in a string
nlines() {
  if [ -z "${1:-}" ]; then printf '0'; else printf '%s\n' "$1" | $GREP -c . ; fi
}

# first N "file:line" locations from grep -n output, comma separated, paths
# made relative to the target
locs() {
  printf '%s\n' "$1" | awk -F: -v root="$TARGET/" -v max="${2:-3}" '
    NF>=2 && NR<=max {
      p=$1; sub(root,"",p);
      printf "%s%s:%s", (NR>1 ? ", " : ""), p, $2
    }'
}

IS_GIT=0
git -C "$TARGET" rev-parse --is-inside-work-tree >/dev/null 2>&1 && IS_GIT=1

printf '# securify-score.sh — target: %s\n' "$TARGET"

# ------------------------------------------------- PL1.1  env in git -------
# Non-Negotiable 2 / Pre-Launch Gate line 1a: nothing env-shaped tracked.
if [ "$IS_GIT" -eq 0 ]; then
  skip "PL1.1" "not a git repository — no tracked-file list to check"
else
  ENVFILES="$(git -C "$TARGET" ls-files 2>/dev/null | $GREP -E '(^|/)\.env' || true)"
  ENVBAD="$(printf '%s\n' "$ENVFILES" | $GREP -vE '\.(example|sample|template|dist)$' | $GREP -v '^$' || true)"
  ENVOK="$(printf '%s\n' "$ENVFILES" | $GREP -E '\.(example|sample|template|dist)$' | $GREP -v '^$' || true)"
  if [ -n "$ENVBAD" ]; then
    fail "PL1.1" "$(nlines "$ENVBAD") env file(s) TRACKED in git: $(printf '%s' "$ENVBAD" | tr '\n' ' ') — rotate every key in them, then purge history (.gitignore does not untrack)"
  else
    fail_note="none tracked"
    [ -n "$ENVOK" ] && fail_note="none tracked (allowed placeholders: $(printf '%s' "$ENVOK" | tr '\n' ' '))"
    pass "PL1.1" "$fail_note"
  fi
fi

# --------------------------------------------------- N2  .gitignore --------
# Non-Negotiable 2: .env* must be ignored BEFORE the first commit.
if [ "$IS_GIT" -eq 0 ]; then
  skip "N2" "not a git repository — .gitignore check not meaningful yet"
elif [ ! -f "$TARGET/.gitignore" ]; then
  fail "N2" ".gitignore missing — add it with .env and .env*.local before the next commit"
elif $GREP -qE '(^|/)\.env' "$TARGET/.gitignore"; then
  pass "N2" ".gitignore covers .env ($(  $GREP -nE '(^|/)\.env' "$TARGET/.gitignore" | tr '\n' ' ' | tr -s ' '))"
else
  fail "N2" ".gitignore exists but has no .env rule"
fi

# --------------------------------------------- PL1.2  hardcoded secrets ----
# Pre-Launch Gate line 1b. Env-var REFERENCES are filtered out; a literal is not.
SEC_HITS="$($GREP -rInE "${EXC[@]}" "${EXCF[@]}" \
  -e 'sk-ant-' -e 'sk-[a-zA-Z0-9]{20}' -e 'whsec_' -e 'service_role' -e 'fc-[a-f0-9]{32}' \
  "$TARGET" 2>/dev/null \
  | $GREP -vE 'process\.env|import\.meta\.env|Deno\.env|os\.environ|ENV\[|getenv|\.env\.(example|sample|template)' || true)"
if [ -n "$SEC_HITS" ]; then
  fail "PL1.2" "$(nlines "$SEC_HITS") possible hardcoded secret(s): $(locs "$SEC_HITS" 3) — confirm, then rotate before anything else"
else
  pass "PL1.2" "no sk-ant-/sk-*/whsec_/service_role/fc-* literals outside env-var references"
fi

# --------------------------------------------- PL2  NEXT_PUBLIC_ secrets ---
# Pre-Launch Gate line 2. The prefix IS the bundle.
NP_HITS="$($GREP -rInE "${EXC[@]}" "${EXCF[@]}" \
  'NEXT_PUBLIC_[A-Z0-9_]*(SECRET|SERVICE|TOKEN|WEBHOOK|PRIVATE)' \
  "$TARGET" 2>/dev/null || true)"
if [ -n "$NP_HITS" ]; then
  fail "PL2" "$(nlines "$NP_HITS") secret-shaped NEXT_PUBLIC_ name(s): $(locs "$NP_HITS" 3) — rename server-side and rotate the value"
else
  pass "PL2" "no NEXT_PUBLIC_*(SECRET|SERVICE|TOKEN|WEBHOOK|PRIVATE) names"
fi

# ------------------------------------------------------ PL3  npm audit -----
# Pre-Launch Gate line 3 / Layer H1.
if [ ! -f "$TARGET/package.json" ]; then
  skip "PL3" "no package.json — not an npm project"
elif ! command -v npm >/dev/null 2>&1; then
  skip "PL3" "npm not on PATH"
elif [ ! -f "$TARGET/package-lock.json" ] && [ ! -f "$TARGET/npm-shrinkwrap.json" ] \
  && [ ! -f "$TARGET/yarn.lock" ] && [ ! -f "$TARGET/pnpm-lock.yaml" ]; then
  skip "PL3" "no lockfile — npm audit needs one, and Layer H1 requires one committed"
else
  AUD="$( (cd "$TARGET" && npm audit --json 2>/dev/null) || true )"
  AUDFLAT="$(printf '%s' "$AUD" | tr -d ' \n\t')"
  if [ -z "$AUDFLAT" ] || ! printf '%s' "$AUDFLAT" | $GREP -q '"vulnerabilities"'; then
    skip "PL3" "npm audit returned no report (offline or registry error) — re-run with network before ship"
  else
    HI="$(printf '%s' "$AUDFLAT" | $GREP -oE '"high":[0-9]+' | tail -1 | cut -d: -f2)"
    CR="$(printf '%s' "$AUDFLAT" | $GREP -oE '"critical":[0-9]+' | tail -1 | cut -d: -f2)"
    HI="${HI:-}"; CR="${CR:-}"
    if [ -z "$HI" ] && [ -z "$CR" ]; then
      skip "PL3" "npm audit report present but severity counts unparseable — run 'npm audit --audit-level=high' by hand"
    else
      HI="${HI:-0}"; CR="${CR:-0}"
      if [ "$((HI + CR))" -gt 0 ]; then
        fail "PL3" "npm audit: $CR critical, $HI high — no critical/high allowed at ship time"
      else
        pass "PL3" "npm audit: 0 critical, 0 high"
      fi
    fi
  fi
fi

# ------------------------------------------------- PL15  CORS wildcard -----
# Pre-Launch Gate line 15 / C8 / O18. Never wildcard, never with credentials.
CORS_A="$($GREP -rIn "${EXC[@]}" "${EXCF[@]}" 'Access-Control-Allow-Origin' "$TARGET" 2>/dev/null | $GREP -F '*' || true)"
CORS_B="$($GREP -rInE "${EXC[@]}" "${EXCF[@]}" -e "origin[[:space:]]*:[[:space:]]*[\"']\*[\"']" -e 'cors\(\)' "$TARGET" 2>/dev/null || true)"
CORS_HITS="$(printf '%s\n%s\n' "$CORS_A" "$CORS_B" | $GREP -v '^$' || true)"
if [ -n "$CORS_HITS" ]; then
  fail "PL15" "$(nlines "$CORS_HITS") wildcard/default CORS site(s): $(locs "$CORS_HITS" 3) — replace with an explicit origin allowlist"
else
  pass "PL15" "no wildcard Access-Control-Allow-Origin, no bare cors()"
fi

# ----------------------------------------------- C7  tokens in storage -----
# Layer C: session tokens in httpOnly cookies, never localStorage.
LS_HITS="$($GREP -rInEi "${EXC[@]}" "${EXCF[@]}" \
  "(local|session)storage\.(set|get|remove)item\([[:space:]]*[\"'][^\"']*(token|jwt|auth|session|access|refresh)" \
  "$TARGET" 2>/dev/null || true)"
if [ -n "$LS_HITS" ]; then
  fail "C7" "$(nlines "$LS_HITS") token(s) in web storage: $(locs "$LS_HITS" 3) — move to an httpOnly cookie (a supabase-js default counts: pin the cookie storage adapter)"
else
  pass "C7" "no token/jwt/session values written to localStorage or sessionStorage"
fi

# -------------------------------------------- D3  unsanitized rendering ----
# Layer D: LLM and user text sanitized before it becomes HTML.
HTML_HITS="$($GREP -rInE "${EXC[@]}" "${EXCF[@]}" \
  -e 'dangerouslySetInnerHTML' -e '\.innerHTML[[:space:]]*=' -e 'v-html' \
  "$TARGET" 2>/dev/null || true)"
if [ -n "$HTML_HITS" ]; then
  fail "D3" "$(nlines "$HTML_HITS") raw-HTML injection site(s): $(locs "$HTML_HITS" 3) — clears only if EVERY site is wrapped in DOMPurify/rehype-sanitize"
else
  pass "D3" "no dangerouslySetInnerHTML / innerHTML= / v-html"
fi

# ------------------------------------------------------ Q1  dead forms -----
# A form posting to "#" has no capture path — and therefore no consent record.
FORM_HITS="$($GREP -rInEi "${EXC[@]}" "${EXCF[@]}" \
  "<form[^>]*action=[\"'][[:space:]]*#?[[:space:]]*[\"']" \
  "$TARGET" 2>/dev/null || true)"
if [ -n "$FORM_HITS" ]; then
  fail "Q1" "$(nlines "$FORM_HITS") form(s) with a dead action: $(locs "$FORM_HITS" 3) — point them at the capture route or delete them"
else
  pass "Q1" "no action=\"#\" or empty-action forms (single-line match)"
fi

# --------------------------------------------------- Q2  http:// in code ---
# Cleartext transport / mixed content. Localhost and schema URLs excluded.
HTTP_HITS="$($GREP -rIn "${EXC[@]}" "${EXCF[@]}" '--exclude=*.md' '--exclude=*.txt' \
  'http://' "$TARGET" 2>/dev/null \
  | $GREP -vE 'localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|www\.w3\.org|schema\.org|purl\.org|xmlns|!DOCTYPE|DTD|\.local|example\.(com|org)|\$\{|%s' || true)"
if [ -n "$HTTP_HITS" ]; then
  fail "Q2" "$(nlines "$HTTP_HITS") http:// reference(s) in code: $(locs "$HTTP_HITS" 3) — HTTPS only"
else
  pass "Q2" "no non-local http:// references in code"
fi

# --------------------------------------------------------------- tail ------

printf '# summary: pass=%s fail=%s skip=%s — automatable subset only; the rest is manual-verify\n' \
  "$PASSN" "$FAILN" "$SKIPN"

[ "$FAILN" -gt 0 ] && exit 1
exit 0
