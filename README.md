# Go Auth'd API – System Design

An authentication and authorization API built in Go as a learning project. Focus: real auth semantics — secure password storage, session/token lifecycle, middleware, and rate limiting — not just a happy-path login endpoint.

**Live:** Not deployed yet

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

## Open Design Decisions

Fill these in before implementation starts. Each one changes the schema and middleware.

- [ ] **Credential model:** sessions (opaque token + server-side store) vs JWTs vs both. Where is state stored? What does logout/password-change revocation look like?
- [ ] **Storage:** Postgres, Redis, or both. Which tables/keys exist?
- [ ] **Password hashing:** algorithm choice, cost, and column size.
- [ ] **Rate limit policies:** which routes, what limits, which key (IP / username / user ID), fail-open or fail-closed.
- [ ] **Repo shape:** single service repo, or an importable auth package plus demo app (like the rate limiter)?
- [ ] **Transport:** cookie-based (web) or `Authorization` header (API clients) or both.
- [ ] **Config:** which environment variables are required, which have defaults.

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
| `/healthz` skeleton server | Implemented |
| Design decisions | Open |
| Schema + migrations | Not started |
| Register / login / logout / me | Not started |
| Auth middleware | Not started |
| Rate limiter integration | Not started |
| Tests | Not started |
| Bruno collection | Not started |

## Getting Started

```bash
go run .
curl http://localhost:8080/healthz
```

`PORT` defaults to `8080` for now.

## License

MIT
