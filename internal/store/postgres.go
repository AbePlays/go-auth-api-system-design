package store

import (
	"context"
	"errors"

	"github.com/AbePlays/go-auth-api-system-design/internal/utils"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresUserStore struct {
	pool *pgxpool.Pool
}

func NewPostgresUserStore(ctx context.Context, databaseURL string) (*PostgresUserStore, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &PostgresUserStore{pool: pool}, nil
}

func (s *PostgresUserStore) Close() {
	s.pool.Close()
}

func (s *PostgresUserStore) CreateUser(ctx context.Context, email, passwordHash string) (User, error) {
	email = utils.NormalizeEmail(email)

	var u User
	err := s.pool.QueryRow(ctx,
		`INSERT INTO users (email, password_hash) VALUES ($1, $2)
		 RETURNING id, email, password_hash, created_at`,
		email, passwordHash,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return User{}, ErrEmailTaken
		}
		return User{}, err
	}

	return u, nil
}

func (s *PostgresUserStore) GetUserByEmail(ctx context.Context, email string) (User, error) {
	return s.queryUser(ctx,
		`SELECT id, email, password_hash, created_at FROM users WHERE email = $1`,
		utils.NormalizeEmail(email),
	)
}

func (s *PostgresUserStore) GetUserByID(ctx context.Context, id string) (User, error) {
	return s.queryUser(ctx,
		`SELECT id, email, password_hash, created_at FROM users WHERE id = $1`,
		id,
	)
}

func (s *PostgresUserStore) queryUser(ctx context.Context, query, arg string) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx, query, arg).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrUserNotFound
		}
		return User{}, err
	}
	return u, nil
}
