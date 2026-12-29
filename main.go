package main

import (
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/AbePlays/go-auth-api-system-design/internal/api"
	"github.com/AbePlays/go-auth-api-system-design/internal/store"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	mem := store.NewMemoryStore()
	h := api.New(mem, mem, 24*time.Hour, false)

	slog.Info("listening", "port", port)
	if err := http.ListenAndServe(":"+port, h.Routes()); err != nil {
		slog.Error("server failed", "error", err)
		os.Exit(1)
	}
}
