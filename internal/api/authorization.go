package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AbePlays/go-auth-api-system-design/internal/auth"
	"github.com/AbePlays/go-auth-api-system-design/internal/store"
)

const authorizationCodeTTL = time.Minute

func (h *Handler) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	clientID := r.URL.Query().Get("client_id")
	redirectURI := r.URL.Query().Get("redirect_uri")
	state := r.URL.Query().Get("state")
	codeChallenge := r.URL.Query().Get("code_challenge")
	if clientID == "" || redirectURI == "" || state == "" || len(state) > 512 || len(codeChallenge) != 43 || r.URL.Query().Get("code_challenge_method") != "S256" {
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}

	client, err := h.authorizationCodes.GetAuthorizationClient(r.Context(), clientID)
	if errors.Is(err, store.ErrAuthorizationClientInvalid) || (err == nil && client.Disabled) {
		http.Error(w, "invalid authorization client or redirect URI", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "authorization service unavailable", http.StatusInternalServerError)
		return
	}
	if err := h.authorizationCodes.IsRedirectURIAllowed(r.Context(), clientID, redirectURI); err != nil {
		if errors.Is(err, store.ErrAuthorizationClientInvalid) {
			http.Error(w, "invalid authorization client or redirect URI", http.StatusBadRequest)
		} else {
			http.Error(w, "authorization service unavailable", http.StatusInternalServerError)
		}
		return
	}

	user, err := h.currentUser(r)
	if err != nil {
		if errors.Is(err, store.ErrSessionNotFound) || errors.Is(err, store.ErrUserNotFound) {
			loginURL := "/login?return_to=" + url.QueryEscape(r.URL.RequestURI())
			http.Redirect(w, r, loginURL, http.StatusSeeOther)
			return
		}
		http.Error(w, "authentication service unavailable", http.StatusInternalServerError)
		return
	}

	rawCode, codeHash, err := auth.NewAuthorizationCode()
	if err != nil {
		http.Error(w, "could not create authorization code", http.StatusInternalServerError)
		return
	}
	if err := h.authorizationCodes.CreateAuthorizationCode(r.Context(), codeHash, clientID, redirectURI, codeChallenge, user.ID, authorizationCodeTTL); err != nil {
		http.Error(w, "could not create authorization code", http.StatusInternalServerError)
		return
	}

	callback, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "invalid redirect URI", http.StatusBadRequest)
		return
	}
	query := callback.Query()
	query.Set("code", rawCode)
	query.Set("state", state)
	callback.RawQuery = query.Encode()
	http.Redirect(w, r, callback.String(), http.StatusSeeOther)
}

type authorizationCodeExchangeRequest struct {
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier"`
}

func (h *Handler) handleAuthorizationCodeExchange(w http.ResponseWriter, r *http.Request) {
	clientID, clientSecret, ok := r.BasicAuth()
	if !ok || clientID == "" || clientSecret == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="authorization-code"`)
		writeError(w, http.StatusUnauthorized, "invalid client credentials")
		return
	}

	client, err := h.authorizationCodes.GetAuthorizationClient(r.Context(), clientID)
	if errors.Is(err, store.ErrAuthorizationClientInvalid) || (err == nil && (client.Disabled || subtle.ConstantTimeCompare([]byte(client.SecretHash), []byte(auth.HashSessionToken(clientSecret))) != 1)) {
		writeError(w, http.StatusUnauthorized, "invalid client credentials")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	var req authorizationCodeExchangeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Code == "" || req.RedirectURI == "" || len(req.CodeVerifier) < 43 || len(req.CodeVerifier) > 128 {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if err := h.authorizationCodes.IsRedirectURIAllowed(r.Context(), clientID, req.RedirectURI); err != nil {
		if errors.Is(err, store.ErrAuthorizationClientInvalid) {
			writeError(w, http.StatusUnauthorized, "invalid client credentials")
		} else {
			writeError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	userID, err := h.authorizationCodes.ConsumeAuthorizationCode(r.Context(), auth.HashSessionToken(req.Code), clientID, req.RedirectURI, auth.CodeChallengeS256(req.CodeVerifier))
	if err != nil {
		if errors.Is(err, store.ErrAuthorizationCodeInvalid) {
			writeError(w, http.StatusUnauthorized, "invalid authorization code")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"user_id": userID})
}

func safeAuthorizationReturn(value string) string {
	if value == "" || !strings.HasPrefix(value, "/authorize?") {
		return ""
	}
	u, err := url.ParseRequestURI(value)
	if err != nil || u.IsAbs() || u.Host != "" || u.Path != "/authorize" {
		return ""
	}
	return u.RequestURI()
}
