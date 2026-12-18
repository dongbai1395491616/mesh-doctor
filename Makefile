BINARY := mesh-doctor
SHORT_BINARY := mdoc
VERSION ?= 0.1.0
LDFLAGS := -s -w -X github.com/dongbai1395491616/mesh-doctor/internal/version.Version=$(VERSION)

.PHONY: build test vet fmt dogfood install demo clean

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/mesh-doctor
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/$(SHORT_BINARY) ./cmd/mdoc

test:
	go test -race -v ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

dogfood:
	asg scan . --roast --lang en --fail-on low --max-slop-score 0

install: build
	mkdir -p $(HOME)/.local/bin
	cp bin/$(BINARY) $(HOME)/.local/bin/$(BINARY)
	cp bin/$(SHORT_BINARY) $(HOME)/.local/bin/$(SHORT_BINARY)

demo: build
	./bin/$(BINARY) serve --demo

clean:
	rm -rf bin dist coverage.txt
