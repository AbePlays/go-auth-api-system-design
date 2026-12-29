.PHONY: run test vet build fmt migrate-up migrate-down compose-up compose-down reset

run:
	PORT=8080 \
	DATABASE_URL="postgres://postgres:postgres@localhost:5432/authapi?sslmode=disable" \
	REDIS_URL="redis://localhost:6379/0" \
	SESSION_TTL_HOURS=24 \
	COOKIE_SECURE=false \
	go run .

test:
	DATABASE_URL="postgres://postgres:postgres@localhost:5432/authapi?sslmode=disable" \
	REDIS_URL="redis://localhost:6379/0" \
	go test ./... -race

vet:
	go vet ./...

build:
	go build ./...

fmt:
	test -z "$$(gofmt -l .)"

migrate-up:
	migrate -path db/migrations -database postgres://postgres:postgres@localhost:5432/authapi?sslmode=disable up

migrate-down:
	migrate -path db/migrations -database postgres://postgres:postgres@localhost:5432/authapi?sslmode=disable down 1

compose-up:
	docker compose up --build

compose-down:
	docker compose down

reset:
	docker compose down -v
