# HTTP, Routing, Middleware & Auth Attack Classes

Distilled from Cloudflare's `WEB-PROTOCOL-AND-AUTH.md` and `ATTACK-CLASSES.md`
for focused route and middleware audits.

## 1. Authentication Coverage & Bypass
- **Routes outside the auth layer:** Endpoints registered outside a protected
  middleware group, registered before global auth middleware, in a fallback /
  catch-all route, or exposed on debug/admin/metrics paths.
- **Public-path allowlist bypass:** Middleware skipping auth via prefix,
  suffix, regex, or raw-path matching (e.g. `/public/../admin`, trailing slash,
  case change, encoded `%2F`). Policy must match the canonical dispatched route.
- **Method-override & verb confusion:** `X-HTTP-Method-Override`, `_method`
  form/query fields, or `HEAD`/`OPTIONS` fallback evaluated *after* auth, CSRF,
  or rate-limit middleware instead of before.
- **Fail-open auth/middleware:** `catch` blocks, empty config defaults, missing
  secrets, or cache/DB errors that return `true` / call `$next($request)`
  instead of denying.

## 2. Authorization, IDOR & Tenant Isolation
- **Authentication without authorization:** Route verifies the user is logged
  in, but never verifies role, permission, policy, or ownership of the target
  resource ID.
- **Cross-tenant access (IDOR / BOLA):** Route parameter or body ID resolves a
  record belonging to another tenant/account/organization because queries or
  route model bindings are not scoped to the authenticated principal's tenant.
- **Sibling / alternate-path bypass:** One endpoint (e.g. bulk action, export,
  legacy v1 route, webhook, or mobile endpoint) performs the same state change
  or data read with a weaker permission check than its peer.
- **Property-level write abuse (Mass Assignment / BOPLA):** Request body binds
  privileged fields (`role`, `is_admin`, `tenant_id`, `status`, `verified_at`,
  `price`) because no strict per-role writable allowlist is enforced.
- **Property-level read exposure:** List, detail, search, or export endpoints
  return full models or nested relations containing tokens, hashes, internal
  notes, or other users' PII.

## 3. Middleware Ordering & Normalization Differentials
- **One input, two readers:** Router/proxy/WAF normalizes path, host, or
  headers differently from authorization middleware or handler (`raw` vs
  `decoded` vs `cleaned` vs `case-folded` vs `first`/`last` of duplicate
  headers/params).
- **Host & `X-Forwarded-*` trust:** Trusting `Host`, `X-Forwarded-Host`,
  `X-Forwarded-For`, or `X-Forwarded-Proto` from untrusted clients—affecting
  password-reset links, signed URLs, tenant routing, IP allowlists, or rate
  limiting.
- **Middleware ordering bugs:** Rate limiting, body-size limits, CORS, CSRF, or
  tenant context middleware running in the wrong order (e.g. tenant context set
  *after* authorization, or method override applied *after* CSRF).

## 4. Browser Sessions, CSRF & CORS
- **CSRF on cookie-authenticated mutations:** State-changing routes accepting
  session/cookie credentials without an anti-CSRF token, strict `Origin`/
  `Fetch-Metadata` check, or effective `SameSite` enforcement—especially routes
  excluded from CSRF middleware or accepting `GET` for state changes.
- **Permissive CORS with credentials:** Reflecting arbitrary `Origin` or using
  wildcard/broad regex patterns alongside `Access-Control-Allow-Credentials:
  true`, allowing cross-origin sites to read authenticated responses.
- **Session fixation & missing invalidation:** Session ID not regenerated on
  login, MFA completion, impersonation, or privilege change; sessions/tokens
  not invalidated on logout, password change, or account disable.
- **Cookie scope & transport:** Missing `Secure`, `HttpOnly`, or appropriate
  `SameSite` on sensitive cookies, or overly broad `Domain`/`Path` when a
  concrete less-trusted origin or network path can exploit it.

## 5. Tokens, OAuth/OIDC, MFA & Account Lifecycle
- **JWT / Bearer token binding:** Missing verification of signature, pinned
  algorithm, `exp`, `nbf`, `iss`, `aud`, or token scopes/abilities. Accepting a
  token issued for one audience/purpose on another route.
- **OAuth/OIDC callback & state binding:** Open/loose `redirect_uri`, missing
  session-bound `state` or PKCE, or account-linking callback not bound to the
  initiating authenticated session.
- **MFA / WebAuthn / step-up bypass:** Alternate API route skips MFA/step-up
  check; enrollment or disablement lacks fresh authentication; WebAuthn
  challenge/origin/RP ID/userHandle not bound to the initiating session.
- **Password reset, invite & recovery flows:** Weak/predictable tokens, missing
  expiry or single-use consumption, Host-header poisoning in reset URLs, or
  invite/transfer taking target role/tenant from request input instead of the
  stored artifact.
- **Revocation & account disable:** Disabled/deleted users' API tokens, refresh
  tokens, or cached auth decisions still accepted on API routes.

## 6. Webhooks, Third-Party APIs & Rate Limits
- **Webhook authentication & replay:** Missing HMAC/signature verification,
  non-constant-time comparison, missing timestamp/nonce replay window, or
  trusting client-supplied IP/headers without verified proxy/signature.
- **API key scope & exposure:** Static/shared keys granting broader tenant or
  action access than intended; keys leaked in URLs, logs, or responses.
- **Missing pre-auth rate limits & input bounds:** Unbounded login, OTP,
  password-reset, invite-token, or public write/email-sending routes;
  unbounded pagination (`per_page`) or bulk/export endpoints.

## 7. Route-Reachable Injection, SSRF & File Handling
- **SQL / Query / Sort-column injection:** Unvalidated `sort`, `orderBy`,
  `filter`, or raw query fragments interpolated from request parameters.
- **SSRF & Open Redirect:** User-controlled callback/webhook/avatar/redirect
  URLs fetched by the server or passed to redirects without scheme/host/IP
  allowlisting (including redirect following).
- **Path traversal & upload handling:** User-controlled filenames/paths in
  downloads, exports, or uploads without canonical path containment.
