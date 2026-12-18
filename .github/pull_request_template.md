## Summary
- Describe the fix, diagnostic enhancement, or test improvement.

## Verification
- [ ] `gofmt -l .` is empty
- [ ] `go vet ./...` passes
- [ ] `go test -race ./...` passes
- [ ] `asg scan . --fail-on low --max-slop-score 0` passes (`100/100 S+`)
- [ ] Updated `CHANGELOG.md` (if user-visible)
