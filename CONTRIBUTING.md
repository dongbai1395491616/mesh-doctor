# Contributing to mesh-doctor

Thanks for contributing! Keep changes zero-dependency, safe for cross-platform execution (Linux/WSL2/macOS/Windows), and covered by tests.

## Local Verification Checklist

```bash
test -z "$(gofmt -l .)"
go vet ./...
go test -race -cover ./...
asg scan . --fail-on low --max-slop-score 0
```

## Guidelines
- Keep `go.mod` free of external dependencies (`CGO_ENABLED=0` static build).
- Never commit real Tailscale keys, private IPs, or personal network dumps in tests or fixtures (use RFC 5737 / RFC 2544 / CGNAT sample values).
- Update `CHANGELOG.md` under `[Unreleased]` for user-visible fixes or features.
