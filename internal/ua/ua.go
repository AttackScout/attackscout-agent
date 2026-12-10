// Package ua builds the User-Agent header of every request of the tool:
// its name, its version and the address of its source, nothing else.
package ua

import "strings"

// Repo is the home of the tool, named in the User-Agent so that the operator
// of a server it talks to can see what it is.
const Repo = "https://github.com/AttackScout/attackscout-agent"

// String returns "attackscout-agent/<version> (+<repo>)".
func String(version string) string {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if version == "" {
		version = "dev"
	}
	return "attackscout-agent/" + version + " (+" + Repo + ")"
}
