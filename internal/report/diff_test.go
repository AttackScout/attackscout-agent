package report

import (
	"testing"

	"github.com/attackscout/attackscout-agent/internal/scan"
)

func TestCompare(t *testing.T) {
	a := SavedFinding{ID: "php-eol", Severity: "high", Rank: scan.High, Path: "php -v", Component: "PHP"}
	b := SavedFinding{ID: "vulnerable-component", Severity: "critical", Rank: scan.Critical, Component: "lodash", Version: "4.17.20", CVE: "CVE-2021-23337"}
	b2 := b
	b2.Version = "4.17.19" // same CVE, other version: unchanged
	c := SavedFinding{ID: "header-hsts", Severity: "low", Rank: scan.Low}
	d := SavedFinding{ID: "cert-expired", Severity: "critical", Rank: scan.Critical, Path: "/etc/ssl/site.pem"}
	got := Compare(Saved{Findings: []SavedFinding{a, b, c}}, Saved{Findings: []SavedFinding{c, b2, d}})
	if len(got.New) != 1 || got.New[0].ID != "cert-expired" || len(got.Fixed) != 1 || got.Fixed[0].ID != "php-eol" {
		t.Fatalf("%+v", got)
	}
	if len(got.Unchanged) != 2 || got.Unchanged[0].ID != "vulnerable-component" || got.Unchanged[1].ID != "header-hsts" {
		t.Fatalf("unchanged must be sorted, most severe first: %+v", got.Unchanged)
	}
	if e := Compare(Saved{}, Saved{}); e.New == nil || e.Fixed == nil || e.Unverified == nil || e.Unchanged == nil {
		t.Fatal("empty lists must be [] in JSON, not null")
	}
}
