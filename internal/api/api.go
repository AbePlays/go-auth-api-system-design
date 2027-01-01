package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/AbePlays/go-auth-api-system-design/internal/limiter"
	"github.com/AbePlays/go-auth-api-system-design/internal/store"
	"github.com/AbePlays/go-auth-api-system-design/internal/ui"
	"github.com/AbePlays/go-rate-limiter-system-design/ratelimit"
)

const sessionCookieName = "session_id"

type Handler struct {
	authorizationCodes store.AuthorizationCodeStore
	users              store.UserStore
	sessions           store.SessionStore
	limiters           *ratelimit.PolicySet
	sessionTTL         time.Duration
	cookieSecure       bool
	pages              *ui.Handler
}

func New(authorizationCodes store.AuthorizationCodeStore, users store.UserStore, sessions store.SessionStore, limiters *ratelimit.PolicySet, sessionTTL time.Duration, cookieSecure bool) *Handler {
	return &Handler{
		authorizationCodes: authorizationCodes,
		users:              users,
		sessions:           sessions,
		limiters:           limiters,
		sessionTTL:         sessionTTL,
		cookieSecure:       cookieSecure,
		pages:              ui.New(),
	}
}

func (h *Handler) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.handleHomePage)
	mux.HandleFunc("GET /about", h.handleAboutPage)
	mux.HandleFunc("GET /login", h.handleLoginPage)
	mux.HandleFunc("GET /authorize", h.handleAuthorize)
	mux.HandleFunc("GET /register", h.handleRegisterPage)
	mux.HandleFunc("GET /account", h.requirePageAuth(h.rateLimit("api", userOrIPKey, h.handleAccountPage)))
	mux.HandleFunc("GET /healthz", h.handleHealthz)
	mux.HandleFunc("POST /register", h.rateLimit("register", limiter.IPKey, h.handleRegister))
	mux.HandleFunc("POST /login", h.rateLimit("login_ip", limiter.IPKey, h.handleLogin))
	mux.HandleFunc("POST /logout", h.handleLogout)
	mux.HandleFunc("POST /auth/code/exchange", h.handleAuthorizationCodeExchange)
	mux.HandleFunc("GET /me", h.requireAuth(h.rateLimit("api", userOrIPKey, h.handleMe)))
	mux.HandleFunc("GET /protected", h.requireAuth(h.rateLimit("api", userOrIPKey, h.handleProtected)))
	return mux
}

func (h *Handler) rateLimit(policy string, keyFn ratelimit.KeyFunc, next http.HandlerFunc) http.HandlerFunc {
	if h.limiters == nil {
		return next
	}
	return ratelimit.PolicyMiddlewareWithKey(h.limiters, policy, keyFn, next).ServeHTTP
}

func userOrIPKey(r *http.Request) string {
	if u, ok := userFromContext(r.Context()); ok {
		return "user:" + u.ID
	}
	return limiter.IPKey(r)
}

func (h *Handler) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
