package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/AbePlays/go-auth-api-system-design/internal/utils"
)

type MemoryStore struct {
	mu           sync.RWMutex
	userIdMap    map[string]User
	userEmailMap map[string]User
	sessions     map[string]Session
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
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
