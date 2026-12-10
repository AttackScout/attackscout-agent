package ua

import "testing"

func TestString(t *testing.T) {
	for in, want := range map[string]string{
		"0.3.0":  "attackscout-agent/0.3.0 (+https://github.com/AttackScout/attackscout-agent)",
		"v0.3.0": "attackscout-agent/0.3.0 (+https://github.com/AttackScout/attackscout-agent)",
		"":       "attackscout-agent/dev (+https://github.com/AttackScout/attackscout-agent)",
	} {
		if got := String(in); got != want {
			t.Errorf("String(%q) = %q, want %q", in, got, want)
		}
	}
}
