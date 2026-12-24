package engine

import (
	"os"
	"testing"
)

func TestAutoDetectorAllModules(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"example.com", "site"},
		{"https://news.ycombinator.com/item?id=1", "site"},
		{"1.1.1.1", "ip"},
		{"2606:4700:4700::1111", "ip"},
		{"me", "ip"},
		{"@torvalds", "nick"},
		{"torvalds", "nick"},
		{"security@example.org", "email"},
		{"torvalds/linux", "git"},
		{"https://gitlab.com/inkscape/inkscape", "git"},
		{"0xd90e2f925da726b50c4ed8d0fb90ad053324f31b", "wallet"},
		{"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "wallet"},
		{"bc1qgdjqv0av3q56jvd82tkdjpy7gdp9ut8tlqmgrpmv24sq90ecnvqqjwvw97", "wallet"},
		{"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "wallet"},
		{"+7 (926) 123-45-67", "phone"},
		{"+888 0123 4567", "phone"},
		{"220070", "bin"},
		{"42763800", "bin"},
		{"AKIAIOSFODNN7EXAMPLE", "token"},
		{"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "token"},
		{"CVE-2024-3094", "ioc"},
		{"AS13335", "ioc"},
		{"00:50:56:c0:00:08", "ioc"},
		{"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "ioc"},
		{"opsec", "opsec"},
		{"email:alice@example.org", "email"},
		{"git:torvalds", "git"},
		{"ioc:AS13335", "ioc"},
	}
	for _, tc := range cases {
		got, _, _ := DetectTargetModule(tc.in)
		if got != tc.want {
			t.Errorf("DetectTargetModule(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if selfBin, err := os.Executable(); err == nil && selfBin != "" {
		if got, _, _ := DetectTargetModule(selfBin); got != "file" {
			t.Fatalf("DetectTargetModule(selfBin %q) = %q, want file", selfBin, got)
		}
	}
}

func TestModuleLookupAndProgressPhases(t *testing.T) {
	if idx, ok := ResolveMenuModuleIndex("7"); !ok || AllModules[idx].ID != "phone" {
		t.Fatalf("ResolveMenuModuleIndex(7) = (%d, %v)", idx, ok)
	}
	if idx, ok := ResolveMenuModuleIndex("b"); !ok || AllModules[idx].ID != "bin" {
		t.Fatalf("ResolveMenuModuleIndex(b) = (%d, %v)", idx, ok)
	}
	if spec, ok := FindModuleSpec("sherlock"); !ok || spec.ID != "nick" {
		t.Fatalf("FindModuleSpec(sherlock) = (%+v, %v)", spec, ok)
	}
	if spec, ok := FindModuleSpec("hibp"); !ok || spec.ID != "pass" {
		t.Fatalf("FindModuleSpec(hibp) = (%+v, %v)", spec, ok)
	}

	for _, mod := range AllModules {
		phases := BuildProgressPhasesForModule(mod.ID)
		if len(phases) == 0 {
			t.Errorf("BuildProgressPhasesForModule(%q) returned empty slice", mod.ID)
		}
	}
}
