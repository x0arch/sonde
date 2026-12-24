package main

import "testing"

func TestParseCLIFlagsAndStrictEnv(t *testing.T) {
	t.Setenv("SONDE_STRICT", "")
	t.Setenv("NO_COLOR", "")

	cfg, err := parseCLI([]string{"--strict", "--timeout=12.5", "--json=-", "site", "example.com"})
	if err != nil {
		t.Fatalf("parseCLI error: %v", err)
	}
	if !cfg.Strict || cfg.TimeoutSec != 12.5 || cfg.JSONOut != "-" || cfg.Module != "site" || len(cfg.Targets) != 1 || cfg.Targets[0] != "example.com" {
		t.Fatalf("unexpected cliConfig: %+v", cfg)
	}

	cfg2, err := parseCLI([]string{"--fail-closed", "--tor", "--no-color", "1.1.1.1"})
	if err != nil {
		t.Fatalf("parseCLI error: %v", err)
	}
	if !cfg2.Strict || !cfg2.ForceTor || !cfg2.NoColor || cfg2.Module != "auto" {
		t.Fatalf("unexpected cliConfig2: %+v", cfg2)
	}

	t.Setenv("SONDE_STRICT", "1")
	cfgEnv, err := parseCLI([]string{"example.com"})
	if err != nil || !cfgEnv.Strict {
		t.Fatalf("expected SONDE_STRICT=1 to set Strict=true, got %+v err=%v", cfgEnv, err)
	}

	if _, err := parseCLI([]string{"--unknown-flag"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if _, err := parseCLI([]string{"--timeout=-3"}); err == nil {
		t.Fatal("expected error for negative timeout")
	}
}
