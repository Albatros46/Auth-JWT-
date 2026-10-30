# Auth & JWT Security Tests · REST Assured

[![Auth Security Tests](https://github.com/Albatros46/Auth-JWT-/actions/workflows/auth-tests.yml/badge.svg)](https://github.com/Albatros46/Auth-JWT-/actions/workflows/auth-tests.yml)
![Java](https://img.shields.io/badge/Java-21-orange) ![REST Assured](https://img.shields.io/badge/REST%20Assured-6.2-2C9E58) ![JUnit](https://img.shields.io/badge/JUnit-6-25A162) ![JWT](https://img.shields.io/badge/JWT-security-black) ![Tests](https://img.shields.io/badge/tests-52%20passing-brightgreen) ![Findings](https://img.shields.io/badge/findings-6-orange)

Black-box security tests for the authentication and authorization of my own API, the [Spotify Clone](https://github.com/Albatros46/Spotify_Clone) (Spring Boot 4, Spring Security 7, JWT). The tests only use HTTP — like an attacker — and know nothing about the code.

Part of my 52-week QA Automation roadmap — **Week 15** (auth / JWT and testing my own Spring Boot API).

**Result:** the API holds against token tampering, `alg: none`, expired and foreign-signed tokens, privilege escalation and user enumeration — and the suite found **6 issues**, one of them a real bug that no test inside the API's own repository could see (SC-06, fixed in the API's v1.1.0).

## How it runs

```mermaid
flowchart LR
    subgraph CI["GitHub Actions (every push + nightly)"]
        PG[("PostgreSQL 18<br/>service container")]
        SECRET["openssl rand<br/>JWT secret for this run<br/>(masked)"]
        API["Spotify Clone API<br/>checked out at v1.1.0<br/>built + started"]
        TESTS["52 REST Assured tests"]
        SECRET --> API
        SECRET --> TESTS
        API --> PG
        TESTS -- "HTTP only" --> API
    end
```

The API version is pinned (`API_VERSION: v1.1.0`): the tests document the behaviour of that exact release.

## What is attacked

| Area | Tests | Checked |
|---|---|---|
| Registration & login | 8 | schema of the token answer · no password in answers · **`role: ADMIN` in the sign-up body is ignored** · duplicate e-mail in any letter case · field errors · **same message for wrong password and unknown user** (no user enumeration) · brute force |
| Token structure | 4 | HMAC algorithm, never `none` · only `jti sub type role iat exp` in the payload, nothing secret · 30 min / 7 days lifetime · unique `jti` |
| Token tampering | 18 | payload changed to `ADMIN` / longer lifetime with the old signature · **`alg: none`** · signed with a wrong secret · refresh token used as access token · 7 malformed `Authorization` headers · with the API's secret: expired, unknown user, missing `type`, **valid `role: ADMIN` claim** |
| Session lifecycle | 9 | refresh rotation · **replay of a used refresh token** · access token cannot refresh · logout · password change · e-mail change ends old tokens |
| Authorization | 3 | someone else's song → 403 · someone else's private playlist → **404** (not 403: no id leak) · public playlist readable, not changeable |
| Error answers | 4 | JSON 401 without internals (schema with `additionalProperties: false`) · `nosniff`, `X-Frame-Options: DENY` · `Cache-Control: no-store` on token answers |
| Helpers (offline) | 6 | JWT helper against jwt.io's reference token · masking |

### Forged tokens — and why there is a positive control

Some attacks need a **correctly signed** token with chosen content (expired, for a user that does not exist, with `role: ADMIN`). `Jwt.java` builds them by hand (base64url + HMAC-SHA256, no JWT library, so the tests do not share the API's assumptions). That needs the API's secret, which only CI has: locally these tests are **skipped**, never failed.

A `401` only means something if a correct token would have worked. So the group starts with `control_a_correctly_forged_token_is_accepted` → **200**. And the helper itself is tested against jwt.io's reference token: same header + payload + secret → exactly the same signature.

**Notable:** a token with a valid signature and `role: ADMIN` still gets **403** when deleting someone else's song — the API loads the role from the database, it does not trust the claim.

## Findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| **SC-06** | **High** | **Song upload without a cover → 500** on databases created by the API's original code: the cover became optional, but `ddl-auto=update` never removes a `NOT NULL` constraint. Fresh databases (the API's own tests, its CI) were fine. | **fixed in API v1.1.0** — Flyway migrations, verified on the real database |
| SC-02 | Medium | The access token keeps working **after logout** (until it expires, max. 30 min) | open, pinned by `[KNOWN ISSUE SC-02]` |
| SC-03 | Medium | After a **password change** the old access token keeps working — someone who stole it keeps access (max. 30 min). The API's README claimed "ends all sessions" — corrected. | open, pinned |
| SC-04 | Medium | **No brute-force protection**: 10 (in exploration 15) wrong passwords, then the right one still works; no lockout, no 429 | open, pinned |
| SC-01 | Low | 401 answers lack `WWW-Authenticate: Bearer` (RFC 6750) | open, pinned |
| SC-05 | Info | The signing algorithm follows the length of the secret (HS512 with a 64+ byte secret); the docs said HS256 | API docs corrected |

What held: tampering, `alg: none`, wrong secret, expired token, token type confusion, privilege escalation through sign-up and through the role claim, user enumeration (same message — and the same time: median 89 ms vs. 89 ms measured during exploration), access to other users' resources.

## Secrets stay out of the reports

In an auth test suite almost every request or response contains a secret. `SecretMaskingAllureFilter` masks `password`, `oldPassword`, `newPassword`, `accessToken`, `refreshToken`, the `Authorization` header and **anything that still looks like a JWT**. REST Assured's console logging is off; `Session.toString()` hides password and tokens.

**Checked with a control run:** masking off → the test password in **12** attachment files and **24** different JWTs; masking on → **0 and 0** (516 attachments of a full run, also no trace of the API's JWT secret). In CI the per-run secret is registered with `::add-mask::`.

## Run locally

```bash
# 1. the API (in the Spotify_Clone repository)
./mvnw spring-boot:run

# 2. the tests
mvn test                                   # forging tests are skipped without JWT_SECRET
JWT_SECRET=... mvn test                    # with the API's secret: all 52
mvn test -Dgroups=smoke                    # quick check
mvn test -DexcludedGroups=known-issue      # only the behaviour that is correct today
mvn test -DbaseUri=http://other-host:8042
```

Test users are created with the prefix `authtest-…@example.com` (the API has no delete-account endpoint).

## Structure

```
src/test/java/com/servet/authtests/
├── api/          AuthApi (register, login, refresh, logout, me, password, profile) · ResourceApi (songs, playlists)
├── support/      Jwt (decode, tamper, alg:none, HMAC signing) · SecretMaskingAllureFilter
├── model/        Session (toString without secrets)
└── tests/        RegistrationAndLogin · TokenStructure · TokenTampering · SessionLifecycle · Authorization · ErrorResponse
src/test/resources/schemas/   auth-response.json · error.json
.github/workflows/            builds + starts the API, runs the tests
```

## What I learned
- _TODO: 2–3 sentences in your own words_
