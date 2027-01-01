package ui

import (
	"embed"
	"html/template"
	"net/http"
)

//go:embed *.html
var files embed.FS

type PageData struct {
	Title      string
	Error      string
	Notice     string
	ReturnTo   string
	UserEmail  string
	UserID     string
	IsSignedIn bool
}

type Handler struct {
	templates map[string]*template.Template
}

func New() *Handler {
	templates := make(map[string]*template.Template)
	for _, name := range []string{"home", "login", "register", "account", "about"} {
		templates[name] = template.Must(template.ParseFS(files, "layout.html", name+".html"))
	}
	return &Handler{templates: templates}
}

func (h *Handler) Render(w http.ResponseWriter, name string, data PageData) {
	tmpl, ok := h.templates[name]
	if !ok {
		http.Error(w, "page not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		return
	}
}
