# AGENTS.md

`mesh-doctor` (`mdoc`) is a zero-dependency Go diagnostic, private-DERP orchestration, and Soft-White Web/TUI suite for Tailscale & WireGuard mesh networks.

## Always-On Invariants
- Keep every source file under 800 lines and every function under 100 lines with nesting depth <= 5.
- Never swallow errors silently (`ASG001`), leave placeholder stubs (`ASG002`), or leak debug prints (`ASG007`).
- Keep `go.mod` dependency-free (Go stdlib only) and preserve `CGO_ENABLED=0` 5-platform cross-compilation.
- Default web server binds `127.0.0.1` only; never print private keys or auth tokens to logs.

## Verification Gate (Run Before Every Commit)
```bash
test -z "$(gofmt -l .)"
go vet ./...
go test -race -v ./...
asg scan . --fail-on low --max-slop-score 0
```
