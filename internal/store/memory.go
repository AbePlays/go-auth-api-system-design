package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/AbePlays/go-auth-api-system-design/internal/utils"
)

type authorizationCode struct {
	userID        string
	clientID      string
	redirectURI   string
	codeChallenge string
	expiresAt     time.Time
	consumed      bool
}

type MemoryStore struct {
	authCodes    map[string]authorizationCode
	authClients  map[string]AuthorizationClient
	redirectURIs map[string]map[string]struct{}
	mu           sync.RWMutex
	userIdMap    map[string]User
	userEmailMap map[string]User
	sessions     map[string]Session
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		authCodes:    make(map[string]authorizationCode),
		authClients:  make(map[string]AuthorizationClient),
		redirectURIs: make(map[string]map[string]struct{}),
		userIdMap:    make(map[string]User),
		userEmailMap: make(map[string]User),
		sessions:     make(map[string]Session),
	}
}

func (m *MemoryStore) CreateUser(_ context.Context, email, passwordHash string) (User, error) {
	e := utils.NormalizeEmail(email)

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.userEmailMap[e]; exists {
		return User{}, ErrEmailTaken
	}

	id, err := newID()
	if err != nil {
		return User{}, err
	}

	u := User{
		ID:           id,
		Email:        e,
		PasswordHash: passwordHash,
		CreatedAt:    time.Now().UTC(),
	}
	m.userIdMap[u.ID] = u
	m.userEmailMap[u.Email] = u
	return u, nil
}

func (m *MemoryStore) GetUserByEmail(_ context.Context, email string) (User, error) {
	e := utils.NormalizeEmail(email)

	m.mu.RLock()
	defer m.mu.RUnlock()

	u, ok := m.userEmailMap[e]
	if !ok {
		return User{}, ErrUserNotFound
	}
	return u, nil
}

func (m *MemoryStore) GetUserByID(_ context.Context, id string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if u, exists := m.userIdMap[id]; exists {
		return u, nil
	}

	return User{}, ErrUserNotFound
}

func (m *MemoryStore) CreateSession(_ context.Context, tokenHash, userID string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s := Session{
		TokenHash: tokenHash,
		UserID:    userID,
		ExpiresAt: time.Now().UTC().Add(ttl),
	}

	m.sessions[tokenHash] = s

	return nil
}

func (m *MemoryStore) GetSession(_ context.Context, tokenHash string) (Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	s, exists := m.sessions[tokenHash]
	if !exists || time.Now().UTC().After(s.ExpiresAt) {
		return Session{}, ErrSessionNotFound
	}
	return s, nil
}

func (m *MemoryStore) DeleteSession(_ context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.sessions, tokenHash)
	return nil
}

func (m *MemoryStore) DeleteUserSessions(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for tokenHash, s := range m.sessions {
		if s.UserID == userID {
			delete(m.sessions, tokenHash)
		}
	}
	return nil
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (m *MemoryStore) RegisterAuthorizationClient(clientID, secretHash string, redirectURIs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.authClients[clientID] = AuthorizationClient{ID: clientID, SecretHash: secretHash}
	allowed := make(map[string]struct{}, len(redirectURIs))
	for _, redirectURI := range redirectURIs {
		allowed[redirectURI] = struct{}{}
	}
	m.redirectURIs[clientID] = allowed
}

func (m *MemoryStore) GetAuthorizationClient(_ context.Context, clientID string) (AuthorizationClient, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	client, ok := m.authClients[clientID]
	if !ok || client.Disabled {
		return AuthorizationClient{}, ErrAuthorizationClientInvalid
	}
	return client, nil
}

func (m *MemoryStore) IsRedirectURIAllowed(_ context.Context, clientID, redirectURI string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.redirectURIs[clientID][redirectURI]; !ok {
		return ErrAuthorizationClientInvalid
	}
	return nil
}

func (m *MemoryStore) CreateAuthorizationCode(_ context.Context, codeHash, clientID, redirectURI, codeChallenge, userID string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.authCodes[codeHash] = authorizationCode{
		userID: userID, clientID: clientID, redirectURI: redirectURI, codeChallenge: codeChallenge,
		expiresAt: time.Now().Add(ttl),
	}
	return nil
}

func (m *MemoryStore) ConsumeAuthorizationCode(_ context.Context, codeHash, clientID, redirectURI, codeChallenge string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	code, ok := m.authCodes[codeHash]
	if !ok || code.consumed || code.clientID != clientID || code.redirectURI != redirectURI || code.codeChallenge != codeChallenge || !time.Now().Before(code.expiresAt) {
		return "", ErrAuthorizationCodeInvalid
	}
	code.consumed = true
	m.authCodes[codeHash] = code
	return code.userID, nil
}
