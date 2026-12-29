.PHONY: run test vet build fmt migrate-up migrate-down compose-up compose-down reset

run:
	go run .

test:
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
