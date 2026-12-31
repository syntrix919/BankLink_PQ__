# Safe Browsing review evidence pack — BankLink-PQ

Purpose: everything Google's reviewer needs to clear the false-positive
"Dangerous site" flag on https://bank-link-pq.vercel.app, and the exact
steps to submit. Paste the "Review request text" below into the form.

## What this site is
- BankLink-PQ is an open-source student/hackathon demonstration prototype
  (INNERVE 11.0) exploring post-quantum cryptography for simulated
  bank-to-bank reconciliation-file exchange. Source (public):
  https://github.com/syntrix919/BankLink_PQ__
- It is NOT a real bank and has no affiliation with any financial
  institution. The sign-in page states this prominently, plus:
  "Never enter a real password, PIN, or card number here."
- All data is synthetic demo data. The "PINs" are 4-digit demo codes
  validated server-side against environment-configured values; they are
  never logged, never sent anywhere, and no real credentials exist.

## Why it was likely flagged
A bank-branded sign-in page with a PIN field on a shared *.vercel.app
subdomain matches the shape of current bank-phishing kits abusing
vercel.app hosting. That is a classifier pattern match, not malicious
content: the site loads zero third-party resources (enforced by an
automated regression test), serves no downloads/installers, has no
redirects except same-origin login gating, and its deployed files were
verified byte-equal to the public repository's main branch.

## Evidence checklist for the reviewer
- [x] No external scripts, styles, images, iframes, fonts, or trackers
      (automated test: test_signin_page_identifies_as_demo_and_loads_nothing_external)
- [x] No downloads, installers, or "install software" prompts anywhere
- [x] No redirects to third parties; only fixed same-origin paths
- [x] No obfuscated code; all JS is inline, readable, and verified with `node --check`
- [x] Dependencies pinned exactly; pip-audit shows zero vulnerabilities
      in shipped packages (cryptography, fastapi, uvicorn, httpx, rfc8785)
- [x] Security headers: CSP (default-src 'self'), X-Content-Type-Options,
      X-Frame-Options/frame-ancestors, Referrer-Policy, Permissions-Policy,
      Strict-Transport-Security on HTTPS
- [x] /.well-known/security.txt published (RFC 9116)
- [x] Demonstration identity: page title, meta description, JSON-LD
      sameAs -> public GitHub repo, on-page not-a-real-bank notices
- [x] Authentication: server-side HMAC tokens, HttpOnly SameSite=Lax
      cookie, login rate limiting, generic errors (no stack leaks)

## Review request text (paste-ready)
"This site is a false positive. BankLink-PQ is an open-source student
demonstration prototype (public source: https://github.com/syntrix919/BankLink_PQ__)
simulating post-quantum-secure file exchange between two fictional demo
banks. It collects no real credentials: the 4-digit codes are demo PINs
validated server-side, never logged or transmitted anywhere. The site
loads zero third-party resources, serves no downloads or installers,
and states prominently that it is a demonstration with synthetic data
only and not affiliated with any real bank. It was likely pattern-matched
as bank phishing because of the demo bank branding and PIN field on a
shared vercel.app subdomain. Please re-review and remove the warning."

## Exact submission steps (site owner, ~5 minutes)
1. transparencyreport.google.com/safe-browsing/search — enter
   https://bank-link-pq.vercel.app and confirm the listing + category.
2. search.google.com/search-console — add the site as a URL-prefix
   property and verify ownership (DNS TXT or file upload per Vercel docs).
3. In Search Console open "Security & Manual Actions" -> "Security
   issues" -> request a review; paste the text above.
   Alternative without Search Console:
   safebrowsing.google.com/safebrowsing/report_error/ — choose
   "False positive" and paste the same text.
4. Reviews typically complete within a few days. Do not re-submit
   repeatedly; one pending request per URL.
5. Durable prevention: attach a custom domain in Vercel instead of the
   shared *.vercel.app subdomain, so the site no longer inherits
   reputation risk from unrelated subdomains.

## If the warning is on a different URL
Safe Browsing flags are per-URL. If the blocked address in Chrome's
address bar is a Vercel preview deployment (*-git-*.vercel.app) or an
Arena preview (*.e2b.app) rather than bank-link-pq.vercel.app, that URL
needs its own review (or simply use the production URL).
