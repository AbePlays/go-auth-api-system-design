package api

import (
	"net/http"

	"github.com/AbePlays/go-auth-api-system-design/internal/ui"
)

func (h *Handler) handleHomePage(w http.ResponseWriter, r *http.Request) {
	h.pages.Render(w, "home", ui.PageData{Title: "Welcome"})
}

func (h *Handler) handleAboutPage(w http.ResponseWriter, r *http.Request) {
	h.pages.Render(w, "about", ui.PageData{Title: "About"})
}

func (h *Handler) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	h.pages.Render(w, "login", ui.PageData{
		Title:    "Sign in",
		Error:    r.URL.Query().Get("error"),
		Notice:   r.URL.Query().Get("notice"),
		ReturnTo: r.URL.Query().Get("return_to"),
	})
}

func (h *Handler) handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	h.pages.Render(w, "register", ui.PageData{
		Title:    "Create account",
		Error:    r.URL.Query().Get("error"),
		ReturnTo: r.URL.Query().Get("return_to"),
	})
}

func (h *Handler) handleAccountPage(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	h.pages.Render(w, "account", ui.PageData{
		Title:      "Your account",
		UserEmail:  u.Email,
		UserID:     u.ID,
		Notice:     r.URL.Query().Get("notice"),
		Error:      r.URL.Query().Get("error"),
		IsSignedIn: true,
	})
}
