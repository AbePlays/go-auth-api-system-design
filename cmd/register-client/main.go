package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/AbePlays/go-auth-api-system-design/internal/auth"
	"github.com/AbePlays/go-auth-api-system-design/internal/store"
)

func main() {
	clientID := flag.String("client-id", "", "registered client identifier")
	redirectURIList := flag.String("redirect-uris", "", "comma-separated exact callback URLs")
	flag.Parse()

	if *clientID == "" || *redirectURIList == "" {
		log.Fatal("-client-id and -redirect-uris are required")
	}
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		log.Fatal("DATABASE_URL environment variable not set")
	}

	redirectURIs := make([]string, 0)
	for _, value := range strings.Split(*redirectURIList, ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if err := validateRedirectURI(value); err != nil {
			log.Fatal(err)
		}
		redirectURIs = append(redirectURIs, value)
	}
	if len(redirectURIs) == 0 {
		log.Fatal("at least one redirect URI is required")
	}

	secret, secretHash, err := auth.NewSessionToken()
	if err != nil {
		log.Fatalf("generate client secret: %v", err)
	}

	clients, err := store.NewPostgresUserStore(context.Background(), databaseURL)
	if err != nil {
		log.Fatalf("connect to database: %v", err)
	}
	defer clients.Close()

	if err := clients.RegisterAuthorizationClient(context.Background(), *clientID, secretHash, redirectURIs); err != nil {
		log.Fatalf("register client: %v", err)
	}

	fmt.Printf("Client ID: %s\nClient secret (store securely; shown once): %s\n", *clientID, secret)
}

func validateRedirectURI(value string) error {
	u, err := url.Parse(value)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("invalid redirect URI %q", value)
	}
	if u.Scheme == "https" {
		return nil
	}
	host, _, err := net.SplitHostPort(u.Host)
	if err != nil {
		host = u.Hostname()
	}
	ip := net.ParseIP(host)
	if u.Scheme == "http" && (host == "localhost" || (ip != nil && ip.IsLoopback())) {
		return nil
	}
	return fmt.Errorf("redirect URI must use HTTPS except for localhost development: %q", value)
}
