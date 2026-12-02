# Security checklist for fast-built projects

Why these checks exist: AI-assisted projects tend to get the *happy path* working and skip the part where someone hostile uses the app. The same few holes appear again and again.

## 1. "Just type /admin"
**Problem.** A route such as `/admin`, `/dashboard` or `/api/users` exists, and the only "protection" is that no button links to it. Anyone can type the address.
**Fix.** Every protected route checks, **on the server**, that the caller is logged in *and* has the role. Frontend checks only hide buttons.
**Also check object-level access (IDOR):** `GET /orders/7` must verify that order 7 belongs to the caller. Change the id in the URL and see what happens.
**Rule ids:** `admin-no-auth`, probe `exposed-path`.

## 2. The browser decides the price (and the discount, role, "paid")
**Problem.** The checkout sends `{"price": 1}` or `{"total": 0.01}` and the server saves it. Same with `is_admin`, `role`, `balance`, `status`.
**Fix.** The client sends only *ids and quantities*. The server loads the price from its own database and computes the total. Copy request fields through an allow-list (no `User(**request.json)`).
**Rule ids:** `client-trusted-value`, `mass-assignment`.

## 3. Approving a purchase "behind the scenes"
**Problem.** A page like `/payment/success?order=12` marks order 12 as paid, or the payment webhook accepts any POST. Anyone can open the URL or send the request and get the product for free.
**Fix.** Mark an order paid only (a) from the payment provider's **webhook after verifying its signature** (Stripe `construct_event`, HMAC with a shared secret, constant-time compare), or (b) after re-fetching the payment from the provider's API with your secret key. Make the handler idempotent (same event twice = one order).
**Rule ids:** `payment-from-url`, `webhook-unsigned`.

## 4. Secrets
- Never commit tokens/keys; use environment variables and a `.env.example`. If one leaked, **revoke it first**; deleting the commit is not enough.
- Variables with `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_` prefixes are public. Supabase `service_role` and Firebase admin keys must never reach the browser.
- Rule ids: `secret` (audit.py), `secret-in-frontend`, `supabase-service-key`, `weak-secret-key`, `default-credentials`.

## 5. Database rules
- Firebase: `allow read, write: if true` means the whole database is public. Require `request.auth` and ownership.
- Supabase/Postgres: enable **Row Level Security** on every table exposed to the client and write policies.
- Rule ids: `firebase-open`, `rls-missing`.

## 6. Injection and code execution
- SQL: parameters only (`?`, `%s`, `$1`), never f-strings or concatenation.
- Never `eval`/`exec`/`pickle.loads` data from users; use `yaml.safe_load`; avoid `shell=True`.
- Rule ids: `sql-injection`, `unsafe-exec`.

## 7. Sessions, passwords, CORS
- Passwords: argon2id / bcrypt / scrypt, never MD5/SHA-1 or plain text. Rate-limit login and lock out repeated failures.
- Cookies: `HttpOnly`, `Secure`, `SameSite`. Keep CSRF protection on.
- CORS: allow-list your own origins; never `*` together with credentials.
- JWT: always verify signature, algorithm and expiry.
- Rule ids: `weak-password-hash`, `plaintext-password`, `no-rate-limit`, `csrf-off`, `insecure-cookie`, `cors-open`, `cors-credentials`, `jwt-unverified`.

## 8. Configuration
- `debug=True` in production exposes an interactive console (remote code execution). Rule id: `debug-on`.
- Do not expose `/.env`, `/.git`, backups, database files, `/docs` (API docs) or metrics on the public site. The probe checks these.
- Send security headers (CSP, `X-Content-Type-Options`, frame protection, HSTS on HTTPS).

## What the tools cannot do
They are heuristics. They cannot prove an app is secure, find logic flaws in your business rules, or replace a review. Test the important flows by hand: log in as a normal user and try every admin address; change ids in URLs; tamper with the request body in the browser dev tools.
