# Workflow — API Security Testing

Focused engagement against a REST or GraphQL API. The OWASP API Top 10
is the canonical playbook. Verify every authorization claim with at
least 2 independent methods (verification gate is strict here — auth
findings are notorious for false positives).

## 1. Intake

- **API base URL**: `https://api.example.com/v2` or similar.
- **Schema**: OpenAPI/Swagger spec, GraphQL introspection, or HAR/Postman
  collection. If none provided, the first phase is to discover the
  surface.
- **Auth model**: bearer token, API key, mTLS, OAuth2. Get sample
  credentials at the right scope/role for testing — minimum two roles
  if testing authorization (`user` and `admin`, or two `user`s).
- **Rate limits**: get them up front. Burning the rate limit ends the
  engagement early.

## 2. Scope rules

- **In scope**: the named base URL + every endpoint discoverable from
  it. Do NOT pivot to other APIs on the same TLD.
- **Auth**: only use credentials the operator provided. Do NOT register
  new accounts unless the operator says it's OK.
- **Out of scope**: DoS / load testing — these are stress tests, not
  security tests, and require explicit auth.
- **Out of scope**: 3rd-party APIs the target proxies to (e.g., Stripe,
  Twilio).

## 3. Execution sequence

1. **Schema collection** — fetch OpenAPI/GraphQL introspection, walk
   the spec, list every endpoint + method + auth scope.
2. **Surface mapping** — for endpoints not in the spec, use
   `paramspider`, `arjun`, `katana`, archived URL sources (`gau`,
   `waybackurls`).
3. **Authentication tests** — try unauthenticated access to each
   endpoint that requires auth; try expired/forged tokens
   (`jwt-analyzer`); confirm session lifetime.
4. **Authorization tests (BOLA / BFLA)** — most common API vuln class.
   Try accessing user A's resources with user B's credentials. Probe
   every numeric ID and predictable identifier.
5. **Input validation** — `api-fuzzer`, `x8`, schema-aware fuzzing
   (`api-schema-analyzer`). Test for injection, type confusion, mass
   assignment.
6. **Rate-limit and resource controls** — confirm the API has them and
   that they actually trigger. Don't blow past them in tests.
7. **Information leakage** — error messages, stack traces, header
   leaks, metadata in responses.
8. **GraphQL specifics** (if applicable) — introspection enabled? Field
   suggestion on errors? Query depth/complexity limits?
   `graphql-scanner` for the lazy pass, manual for depth.

## 4. Handoff / summary format

Standard three sections (Confirmed / Hypotheses / Tried-and-ruled-out)
plus an **API Coverage** section listing endpoints tested vs.
endpoints in the spec, so future runs know what's still un-poked.

For each Confirmed authorization finding:
- Show BOTH HTTP exchanges side-by-side (legitimate access + the
  cross-tenant access).
- Name the OWASP API category (BOLA, BFLA, broken auth, etc.).
- Confirm via at least 2 independent methods (e.g., direct ID swap +
  JWT field manipulation OR direct ID swap + observed side-effect).
