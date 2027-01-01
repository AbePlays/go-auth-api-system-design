package api

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"time"

	"github.com/AbePlays/go-auth-api-system-design/internal/auth"
	"github.com/AbePlays/go-auth-api-system-design/internal/limiter"
	"github.com/AbePlays/go-auth-api-system-design/internal/store"
	"github.com/AbePlays/go-auth-api-system-design/internal/utils"
)

type registerRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type userResponse struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	CreatedAt time.Time `json:"created_at"`
}

func newUserResponse(u store.User) userResponse {
	return userResponse{
		ID:        u.ID,
		Email:     u.Email,
		CreatedAt: u.CreatedAt,
	}
}

func (h *Handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeCredentials(r, &req.Email, &req.Password); err != nil {
		h.respondAuthError(w, r, http.StatusBadRequest, "invalid request payload", "/register")
		return
	}

	req.Email = utils.NormalizeEmail(req.Email)
	addr, err := mail.ParseAddress(req.Email)
	if err != nil || addr.Address != req.Email {
		h.respondAuthError(w, r, http.StatusBadRequest, "invalid email", "/register")
		return
	}

	if !utils.ValidatePassword(req.Password) {
		h.respondAuthError(w, r, http.StatusBadRequest, "invalid password", "/register")
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		h.respondAuthError(w, r, http.StatusInternalServerError, "internal server error", "/register")
		return
	}

	u, err := h.users.CreateUser(r.Context(), req.Email, hash)
	if err != nil {
		if errors.Is(err, store.ErrEmailTaken) {
			h.respondAuthError(w, r, http.StatusConflict, "email already registered", "/register")
			return
		}
		h.respondAuthError(w, r, http.StatusInternalServerError, "internal server error", "/register")
		return
	}

	if isBrowserForm(r) {
		loginURL := "/login?notice=account_created"
		if returnTo := safeAuthorizationReturn(r.FormValue("return_to")); returnTo != "" {
			loginURL += "&return_to=" + url.QueryEscape(returnTo)
		}
		http.Redirect(w, r, loginURL, http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusCreated, newUserResponse(u))
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeCredentials(r, &req.Email, &req.Password); err != nil {
		h.respondAuthError(w, r, http.StatusBadRequest, "invalid request payload", "/login")
		return
	}

	email := utils.NormalizeEmail(req.Email)
	if h.limiters != nil {
		decision, limit, ok := h.limiters.Allow("login_email", "email:"+email, limiter.IPKey(r))
		if ok && !decision.Allowed {
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(decision.Remaining))
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(decision.ResetAt, 10))
			w.Header().Set("Retry-After", strconv.Itoa(decision.RetryAfter))
			writeError(w, http.StatusTooManyRequests, "too many login attempts")
			return
		}
	}

	u, err := h.users.GetUserByEmail(r.Context(), email)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			h.respondAuthError(w, r, http.StatusUnauthorized, "invalid credentials", "/login")
			return
		}
		h.respondAuthError(w, r, http.StatusInternalServerError, "internal server error", "/login")
		return
	}

	if !auth.VerifyPassword(u.PasswordHash, req.Password) {
		h.respondAuthError(w, r, http.StatusUnauthorized, "invalid credentials", "/login")
		return
	}

	raw, hash, err := auth.NewSessionToken()
	if err != nil {
		h.respondAuthError(w, r, http.StatusInternalServerError, "internal server error", "/login")
		return
	}

	if err := h.sessions.CreateSession(r.Context(), hash, u.ID, h.sessionTTL); err != nil {
		h.respondAuthError(w, r, http.StatusInternalServerError, "internal server error", "/login")
		return
	}

	h.setSessionCookie(w, raw, int(h.sessionTTL.Seconds()))
	if isBrowserForm(r) {
		if returnTo := safeAuthorizationReturn(r.FormValue("return_to")); returnTo != "" {
			http.Redirect(w, r, returnTo, http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusOK, newUserResponse(u))
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if err := h.sessions.DeleteSession(r.Context(), auth.HashSessionToken(c.Value)); err != nil {
			if isBrowserForm(r) {
				http.Redirect(w, r, "/account?error=logout_failed", http.StatusSeeOther)
				return
			}
			writeError(w, http.StatusInternalServerError, "internal server error")
			return
		}
	}

	h.setSessionCookie(w, "", -1)
	if isBrowserForm(r) {
		http.Redirect(w, r, "/login?notice=signed_out", http.StatusSeeOther)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodeCredentials(r *http.Request, email, password *string) error {
	if isBrowserForm(r) {
		if err := r.ParseForm(); err != nil {
			return err
		}
		*email = r.FormValue("email")
		*password = r.FormValue("password")
		return nil
	}

	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return err
	}
	*email = req.Email
	*password = req.Password
	return nil
}

func isBrowserForm(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mediaType == "application/x-www-form-urlencoded"
}

func (h *Handler) respondAuthError(w http.ResponseWriter, r *http.Request, status int, message, path string) {
	if isBrowserForm(r) {
		query := url.Values{"error": []string{message}}
		if returnTo := safeAuthorizationReturn(r.FormValue("return_to")); (path == "/login" || path == "/register") && returnTo != "" {
			query.Set("return_to", returnTo)
		}
		http.Redirect(w, r, path+"?"+query.Encode(), http.StatusSeeOther)
		return
	}
	writeError(w, status, message)
}
