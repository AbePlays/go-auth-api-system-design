package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AbePlays/go-auth-api-system-design/internal/limiter"
	"github.com/AbePlays/go-auth-api-system-design/internal/store"
)

func newTestServer() http.Handler {
	mem := store.NewMemoryStore()
	return New(nil, mem, mem, nil, time.Hour, false).Routes()
}

func doJSON(t *testing.T, srv http.Handler, method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestRegisterLoginMeLogoutFlow(t *testing.T) {
	srv := newTestServer()

	// Unauthenticated /me and /protected must fail with 401.
	if rec := doJSON(t, srv, http.MethodGet, "/me", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /me unauthenticated = %d, want 401", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodGet, "/protected", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /protected unauthenticated = %d, want 401", rec.Code)
	}

	// Register happy path.
	rec := doJSON(t, srv, http.MethodPost, "/register", `{"email":"Alice@Example.com","password":"supersecret"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /register = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "password") {
		t.Fatalf("register response leaked password field: %s", rec.Body.String())
	}

	var regUser userResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &regUser); err != nil {
		t.Fatalf("unmarshal register response: %v", err)
	}
	if regUser.Email != "alice@example.com" || regUser.ID == "" {
		t.Fatalf("unexpected registered user: %+v", regUser)
	}

	// Duplicate email (case-insensitive) -> 409.
	rec = doJSON(t, srv, http.MethodPost, "/register", `{"email":"alice@example.com","password":"supersecret"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /register = %d, want 409", rec.Code)
	}

	// Invalid email / short password -> 400.
	if rec := doJSON(t, srv, http.MethodPost, "/register", `{"email":"not-an-email","password":"supersecret"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad email POST /register = %d, want 400", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/register", `{"email":"bob@example.com","password":"short"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("short password POST /register = %d, want 400", rec.Code)
	}

	// Wrong password and unknown user -> both 401.
	if rec := doJSON(t, srv, http.MethodPost, "/login", `{"email":"alice@example.com","password":"wrongpassword"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password POST /login = %d, want 401", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/login", `{"email":"nobody@example.com","password":"supersecret"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user POST /login = %d, want 401", rec.Code)
	}

	// Login happy path -> 200 + httpOnly session_id cookie.
	rec = doJSON(t, srv, http.MethodPost, "/login", `{"email":"ALICE@example.com","password":"supersecret"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /login = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" || !sessionCookie.HttpOnly {
		t.Fatalf("expected non-empty HttpOnly %s cookie, got %+v", sessionCookieName, sessionCookie)
	}

	// Authenticated /me -> 200 with correct user.
	rec = doJSON(t, srv, http.MethodGet, "/me", "", sessionCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /me = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var meUser userResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &meUser); err != nil {
		t.Fatalf("unmarshal /me: %v", err)
	}
	if meUser.ID != regUser.ID || meUser.Email != "alice@example.com" {
		t.Fatalf("unexpected /me user: %+v", meUser)
	}

	// Authenticated /protected -> 200.
	if rec := doJSON(t, srv, http.MethodGet, "/protected", "", sessionCookie); rec.Code != http.StatusOK {
		t.Fatalf("GET /protected = %d, want 200", rec.Code)
	}

	// Logout -> 204 and invalidates session.
	rec = doJSON(t, srv, http.MethodPost, "/logout", "", sessionCookie)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST /logout = %d, want 204", rec.Code)
	}

	// Reusing old cookie after logout -> 401.
	if rec := doJSON(t, srv, http.MethodGet, "/me", "", sessionCookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /me after logout = %d, want 401", rec.Code)
	}
}

func TestRateLimitRegister(t *testing.T) {
	mem := store.NewMemoryStore()
	lim, err := limiter.NewInMemory()
	if err != nil {
		t.Fatalf("limiter.NewInMemory failed: %v", err)
	}
	srv := New(nil, mem, mem, lim, time.Hour, false).Routes()

	for i := 0; i < 5; i++ {
		rec := doJSON(t, srv, http.MethodPost, "/register", `{"email":"bad"}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d = %d, want 400", i+1, rec.Code)
		}
	}

	rec := doJSON(t, srv, http.MethodPost, "/register", `{"email":"bad"}`)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("6th attempt = %d, want 429", rec.Code)
	}
}
