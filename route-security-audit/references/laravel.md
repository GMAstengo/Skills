# Laravel Route & Middleware Security Defaults

Check these Laravel-specific defaults and common traps whenever auditing a
Laravel application (both Laravel 10 `app/Http/Kernel.php` +
`RouteServiceProvider` and Laravel 11+ `bootstrap/app.php`).

## 1. Route Registration & Middleware Groups
- **Default groups:**
  - `routes/web.php` gets the `web` middleware group (cookies, session,
    `VerifyCsrfToken`).
  - `routes/api.php` gets the `api` middleware group (stateless, **no CSRF**,
    usually `throttle:api`).
  - Custom route files loaded in `RouteServiceProvider` or `bootstrap/app.php`:
    check which middleware group and prefix they actually receive—routes
    loaded without `web` or `api` get **only** global middleware.
- **`withoutMiddleware(...)`:** Every call to `withoutMiddleware()` on a route
  or group is a high-priority audit target (often strips auth, CSRF, throttle,
  or tenant middleware).
- **Fallback & catch-all routes:** `Route::fallback(...)` or wildcard
  `{any}` routes can bypass group middleware if defined outside the protected
  group.
- **Method spoofing:** Laravel's `Request` honors `_method` in POST bodies and
  `X-HTTP-Method-Override` headers via Symfony's `HttpMethodParameterOverride`.
  Verify middleware checking `$request->method()` or `$request->isMethod()`
  agrees with the dispatched route verb.

## 2. Authentication Guards (Session, Passport, Sanctum, Fortify, WebAuthn)
- **`config/auth.php`:** Check default guard and which guard each route group
  uses (`auth`, `auth:api`, `auth:sanctum`, `auth:web`, custom guards). Mixing
  `auth:web` and `auth:api` can cause cookie-authenticated requests to hit
  CSRF-exempt `/api/*` routes.
- **Passport / OAuth2 (`laravel/passport`):**
  - Check whether routes enforce token scopes (`scope:` / `scopes:` middleware)
    or client credentials (`client` middleware) vs only `auth:api` (which lets
    *any* valid token call the route regardless of scope).
  - Check `Passport::tokensCan(...)`, personal access tokens, token lifetimes,
    and whether `CreateFreshApiToken` middleware puts a session-backed API
    cookie on web responses (making `/api/*` cookie-authenticated).
- **Sanctum (`laravel/sanctum`):**
  - `EnsureFrontendRequestsAreStateful` enables cookie + CSRF auth for
    `SANCTUM_STATEFUL_DOMAINS`; check domain matching and whether `ability:` /
    `abilities:` middleware is enforced on token routes.
- **Fortify / MFA / WebAuthn:**
  - Check `config/fortify.php` enabled `features` (registration, reset,
    two-factor, email verification)—an enabled feature registers routes
    automatically even if the frontend doesn't use them.
  - Check whether 2FA/WebAuthn confirmation middleware (`password.confirm`,
    custom 2FA middleware) covers *every* sensitive API and web route, not just
    UI routes.

## 3. Authorization, Policies, FormRequests & Route Model Binding
- **`FormRequest::authorize()`:** Returning `true` unconditionally is only safe
  if middleware (`can:`, role/permission middleware) or the controller
  (`$this->authorize(...)`, `Gate::authorize(...)`) enforces authorization.
  Flag any mutation where `authorize()` returns `true` *and* no route
  middleware or controller policy checks the caller's right to the resource.
- **Route model binding & IDOR:**
  - Implicit binding (`Route::get('/orders/{order}', ...)`) resolves *any* row
    by ID unless: (a) a Policy/Gate checks ownership/tenant, (b) a global
    tenant scope applies to the model, or (c) `->scopeBindings()` is used on
    nested resources (`/users/{user}/orders/{order}`).
  - Check `Route::bind(...)` or custom `resolveRouteBinding()` for missing
    tenant/ownership filters or soft-deleted record exposure (`withTrashed()`).
- **`Gate::before()`:** Super-admin callbacks must return `null` (not `false`)
  for non-admins, and must check a strictly server-controlled role/flag.
- **`FormRequest` input shadowing (`$this->param` vs `$this->route('param')`):**
  In `FormRequest::authorize()` or `rules()`, magic property access like
  `$this->user` reads **query/body input first** before falling back to route
  parameters. An attacker can send `?user=<own_id>` to pass `authorize()` while
  the controller acts on the route-bound `{user}`. Require `$this->route('...')`.
- **Target-role boundaries & `withTrashed()->restore()` reactivation:**
  - Verify customer/user management routes enforce the *target* user's role (so
    roles like `manage customers` cannot modify or delete staff/admin accounts)
    and constrain submitted `role` / `syncRoles(...)` values to roles the actor
    is permitted to grant.
  - Check invite/registration flows using `withTrashed()` + `restore()`: ensure
    customer flows cannot reactivate soft-deleted staff/admin identities with
    their prior privileged roles intact.
- **Mass assignment:** `$guarded = []` or `$request->all()` / `$request->input()`
  passed into `create()` / `update()` / `fill()` instead of `$request->validated()`
  or `$request->safe()->only(...)`.

## 4. CSRF, CORS, Proxies, Hosts & Sessions
- **CSRF (`VerifyCsrfToken` / `validateCsrfTokens`):** Inspect `$except` array
  for overly broad wildcards (e.g. `api/*` when cookie/session auth is used on
  API routes, or `webhooks/*` accidentally matching non-webhook routes).
- **CORS (`config/cors.php`):**
  - `allowed_origins => ['*']` with `supports_credentials => true` (or broad
    `allowed_origins_patterns`) lets arbitrary origins make credentialed
    requests.
  - Check `paths` to ensure sensitive endpoints aren't unexpectedly exposed.
- **`TrustProxies`:** `$proxies = '*'` with `HEADER_X_FORWARDED_ALL` /
  `HEADER_X_FORWARDED_FOR` trusts client-supplied `X-Forwarded-For`,
  `X-Forwarded-Host`, and `X-Forwarded-Proto` unless an upstream proxy strictly
  strips/overwrites them (mark as `needs_validation` if proxy config is not in
  repo, or `confirmed` if exploitable directly / breaks rate limiting or signed
  URLs).
- **`TrustHosts`:** Absent by default in many Laravel apps; if `APP_URL` isn't
  enforced and `Host` / `X-Forwarded-Host` drives password-reset or signed
  links, check URL generation.
- **Sessions (`config/session.php`):** Check `secure`, `http_only`,
  `same_site`, `domain`, and `encrypt` defaults and whether `.env` overrides
  them safely.

## 5. Signed URLs, Webhooks, Rate Limiting & Debug Tools
- **Signed routes (`signed` middleware):** Check whether `URL::signedRoute` /
  `temporarySignedRoute` is used with expiry, whether `relative` signature
  validation ignores host/scheme, and whether single-use actions (invites,
  password/email confirmations, contract decisions) invalidate the link or
  transition state atomically after first use. Crucially, verify **parameter
  binding**: every target resource ID acted upon (especially on `POST` signed
  routes) must come from the signed URL parameters—never from unsigned request
  body fields—and paired parameters (e.g. `{prospect}` + `{contract}`) must be
  verified to match each other.
- **Destructive `GET` routes:** Any `GET` route that deletes, modifies, or
  triggers side effects bypasses `PreventRequestForgery` *and* still sends
  cookies on cross-site top-level navigations under `SameSite=Lax`.
- **Socialite / SSO auto-provisioning:** Verify OAuth/OIDC callbacks check
  email domain (`hd` / tenant), `email_verified`, and existing account state
  before auto-creating users or assigning privileged roles; never gate admin
  SSO on raw `$request->header('X-Forwarded-For')`.
- **Request-to-job auth context drop:** When a route relies on a request header
  or caller bearer token (e.g. third-party middleware), verify that dispatched
  queued jobs do not silently fall back to server-side service credentials when
  `request()` is empty in the worker.
- **Rate limiting (`throttle` / `RateLimiter::for`):** Check login, OTP/2FA,
  password reset, registration, public form/email endpoints, and webhook/token
  endpoints. Check what key the limiter uses (`$request->ip()`, user ID, email)
  and whether `TrustProxies = '*'` lets callers spoof `X-Forwarded-For` to
  bypass IP throttling.
- **Debug & admin packages:** Check `APP_DEBUG`, and authorization gates for
  `Telescope`, `Horizon`, `Nova`, `Pulse`, `LogViewer`, `Ignition`, or custom
  `/debug` / `/health` / `/artisan` routes.
- **Broadcast channels (`routes/channels.php` & `ShouldBroadcast`):** Verify
  `Broadcast::channel(...)` callbacks check tenant/resource ownership, and
  inspect `ShouldBroadcast` / `ShouldBroadcastNow` events to ensure private
  models or PII are never emitted on a public `Channel` instead of a
  `PrivateChannel` / `PresenceChannel`.
- **Eloquent serialization:** Returning raw models (`return $user;` or
  `Model::all()`) instead of `JsonResource` / `API Resource` can leak fields
  not listed in `$hidden`, or loaded relations (`$with`, `->load(...)`).
