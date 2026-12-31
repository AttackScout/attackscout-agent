# Contributing to attackscout-agent

**In doubt, the tool shows, and never hides.** People trust its silence. When it cannot read a file, does not recognize a version, or is not sure that an exception applies, it says so: "partial", "not checked" or "unknown", with the place and the reason. A false alarm costs a minute; a false "all is well" leaves a site open. A change that makes the tool quieter needs a test which proves that it hides nothing else.

## Before a pull request

- `go vet ./...`, `go test ./...` and `golangci-lint run`. A correction comes with a test that fails without it.
- The tool only reads, and sends nothing by default. A new network address must be in `nonetwork_test.go`, with its reason.
- No secret and no content of a file in a report: names and paths only.
- A line in `CHANGELOG.md`, in the section to come. A new field of the JSON report goes in `docs/report.schema.json`.

A vulnerability of the tool itself: see [SECURITY.md](SECURITY.md), not a public issue.
