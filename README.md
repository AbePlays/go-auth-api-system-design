# Go Auth'd API – System Design

An authentication and authorization API built in Go as a learning project. Focus: real auth semantics — secure password storage, session/token lifecycle, middleware, and rate limiting — not just a happy-path login endpoint.

**Live:** [go-auth-api-system-design.onrender.com](https://go-auth-api-system-design.onrender.com)

## Goal

Build an auth service that:

- Registers and authenticates users
- Exposes protected routes guarded by middleware
- Uses the `go-rate-limiter-system-design` module on auth endpoints
- Has honest, documented trade-offs for token/session handling
- Is reusable as the identity layer for the chat app project

## Requirements

### Functional (v1 draft)

- `POST /register` — create an account
- `POST /login` — authenticate and receive a credential
- `POST /logout` — invalidate the current credential
- `GET /me` — return the authenticated user (protected)
- At least one extra protected demo route to prove the middleware

### Non-Functional

- Passwords are hashed with a slow, salted algorithm; never stored or logged in plaintext
- Auth endpoints are rate limited (per IP and per account where it makes sense)
- Fail-closed by default on Redis errors (matching the rate limiter library default) unless a decision says otherwise
- No secrets in source; config via environment

### Out of Scope (v1)

- OAuth / social login
- Email verification and password reset (candidates for v1.5)
- Multi-factor auth
- Admin/roles UI

## Design Decisions

Settled in Stage 0. Each one shapes the schema and middleware.

- [x] **Credential model:** opaque session ID in an httpOnly cookie (`Secure`, `SameSite=Lax`), stored server-side (token hashed at rest). Logout deletes the session; password change invalidates all of the user's sessions.
- [x] **Storage:** Postgres for users (source of truth); Redis for sessions (TTL expiry). Session lookups failing on Redis errors should fail closed (treat as logged out).
- [x] **Password hashing:** bcrypt (`golang.org/x/crypto/bcrypt`), cost 12 by default; `password_hash TEXT` column (bcrypt output is 60 bytes). Never logged.
- [x] **Rate limit policies:** Redis-backed, fail-closed on Redis errors (the library default).
  - `POST /register` — sliding window, 5/min per client IP.
  - `POST /login` — sliding window, 5/min per client IP **and** 10/min per normalized email (catches both IP spraying and distributed attacks on one account).
  - `GET /me` + protected routes — token bucket, 60 burst / 1 per sec per authenticated user ID (falls back to IP key before auth).
  - `/healthz` — not rate limited.
- [x] **Repo shape:** single service repo with `internal/` packages (`internal/auth`, `internal/store`, `internal/limiter`, `internal/ui`, `internal/config`). The HTTP API is the reuse boundary for the chat app; no top-level importable auth package.
- [x] **Transport:** httpOnly cookie (`session_id`) for browser sessions.
- [x] **Config:** all required — `PORT`, `DATABASE_URL`, `REDIS_URL`, `SESSION_TTL_HOURS` (whole hours, `> 0`), `COOKIE_SECURE` (`true`/`false`). Missing or invalid values fail startup, matching the worker pool's `config.Load()` pattern.

## API Design

Draft — endpoints and error shapes are not final:

```
POST /register   { "email": "...", "password": "..." } -> 201
POST /login      { "email": "...", "password": "..." } -> 200 + credential
POST /logout                                            -> 204
GET  /me                                                -> 200 { "id": "...", "email": "..." }
GET  /healthz                                           -> 200 { "status": "ok" }
```

## Implementation Status

| Area | Status |
| ---- | ------ |
| Repo scaffold, CI, Makefile | Implemented |
| `/healthz` endpoint | Implemented |
| Design decisions | Settled (Stage 0) |
| Schema + migrations | Implemented |
| Register / login / logout / me | Implemented |
| Auth middleware | Implemented |
| Rate limiter integration | Implemented |
| Server-rendered Keyring UI | Implemented |
| Tests | Implemented |
| Bruno collection | Implemented |

## Getting Started

### Run the full stack in Docker

```bash
make compose-up
curl http://localhost:8080/healthz
```

Compose starts Postgres and Redis, waits for both health checks, runs database migrations, and then starts the API. The default Compose settings are for local development (`COOKIE_SECURE=false`). Stop the stack with `make compose-down`; remove its database volume with `make reset`.

### Run the API on the host

Start only the dependencies with `docker compose up -d db redis`, then run:

```bash
make run
```

## Authorization Code Handoff

Registered clients use `GET /authorize` with `client_id`, an exactly registered `redirect_uri`, `state`, `code_challenge`, and `code_challenge_method=S256`. After the auth user signs in, the service redirects to that callback with a short-lived, one-use code and the original state. The code is bound to the client, callback, and PKCE challenge.

The client backend exchanges the code at `POST /auth/code/exchange` using HTTP Basic client authentication and JSON fields `code`, `redirect_uri`, and `code_verifier`. Auth returns only the stable `user_id`. Authorization codes are stored hashed and expire after 60 seconds.

Register a client after migrations have run:

```sh
DATABASE_URL="postgres://..." go run ./cmd/register-client \
  -client-id chat-local \
  -redirect-uris http://localhost:8080/auth/callback,https://chat.example.com/auth/callback
```

The command prints the client secret once. Store it securely in the integrating service. Redirects require HTTPS except for localhost development.

## License

MIT
