.PHONY: run test vet build fmt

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
