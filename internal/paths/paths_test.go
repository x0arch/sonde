package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveExportDirPrecedence(t *testing.T) {
	tmp := t.TempDir()

	// 1. $SONDE_EXPORT_DIR takes top priority and is created if missing.
	customDir := filepath.Join(tmp, "custom_exports")
	t.Setenv("SONDE_EXPORT_DIR", customDir)
	t.Setenv("XDG_DOWNLOAD_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "empty_cfg"))
	if got := ResolveExportDir(); got != customDir {
		t.Fatalf("ResolveExportDir() with SONDE_EXPORT_DIR = %q, want %q", got, customDir)
	}
	if fi, err := os.Stat(customDir); err != nil || !fi.IsDir() {
		t.Fatalf("expected SONDE_EXPORT_DIR to be created: err=%v", err)
	}

	// 2. $XDG_DOWNLOAD_DIR used when existing.
	xdgDir := filepath.Join(tmp, "xdg_dl")
	if err := os.MkdirAll(xdgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SONDE_EXPORT_DIR", "")
	t.Setenv("XDG_DOWNLOAD_DIR", xdgDir)
	if got := ResolveExportDir(); got != xdgDir {
		t.Fatalf("ResolveExportDir() with XDG_DOWNLOAD_DIR = %q, want %q", got, xdgDir)
	}

	// 3. $XDG_CONFIG_HOME/user-dirs.dirs resolves $HOME/downloads without creating ~/Downloads.
	fakeHome := filepath.Join(tmp, "home")
	fakeCfg := filepath.Join(tmp, "cfg")
	fakeDL := filepath.Join(fakeHome, "downloads")
	for _, d := range []string{fakeHome, fakeCfg, fakeDL} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	userDirs := "# comment\nXDG_DOWNLOAD_DIR=\"$HOME/downloads\"\n"
	if err := os.WriteFile(filepath.Join(fakeCfg, "user-dirs.dirs"), []byte(userDirs), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DOWNLOAD_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", fakeCfg)
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	if got := ResolveExportDir(); got != fakeDL {
		t.Fatalf("ResolveExportDir() with user-dirs.dirs = %q, want %q", got, fakeDL)
	}
	entries, err := os.ReadDir(fakeHome)
	if err != nil || len(entries) != 1 || entries[0].Name() != "downloads" {
		t.Fatalf("ResolveExportDir must never create ~/Downloads; fakeHome entries=%v err=%v", entries, err)
	}

	// 4. Fallback to "." when no configured or existing downloads directory exists.
	bareHome := filepath.Join(tmp, "bare_home")
	if err := os.MkdirAll(bareHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "missing_cfg"))
	t.Setenv("HOME", bareHome)
	t.Setenv("USERPROFILE", bareHome)
	if got := ResolveExportDir(); got != "." {
		t.Fatalf("ResolveExportDir() fallback = %q, want '.'", got)
	}
}

func TestExpandUserPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no user home directory")
	}
	if got := ExpandUserPath("~"); got != home {
		t.Fatalf("ExpandUserPath(~) = %q, want %q", got, home)
	}
	if got := ExpandUserPath("~/docs/a.txt"); got != filepath.Join(home, "docs/a.txt") {
		t.Fatalf("ExpandUserPath(~/docs/a.txt) = %q", got)
	}
	if got := ExpandUserPath(`~\docs\a.txt`); got != filepath.Join(home, `docs\a.txt`) {
		t.Fatalf("ExpandUserPath(~\\docs\\a.txt) = %q", got)
	}
	if got := ExpandUserPath("/etc/hosts"); got != "/etc/hosts" {
		t.Fatalf("ExpandUserPath(/etc/hosts) = %q", got)
	}
}

func TestLooksLikeLocalPath(t *testing.T) {
	wantTrue := []string{
		"/tmp/sample.bin",
		"./sonde",
		"../report.pdf",
		"~/notes.txt",
		`.\sonde.exe`,
		`..\archive.zip`,
		`~\doc.pdf`,
		`\\fileserver\share\payload.bin`,
		`C:\Users\alice\sample.exe`,
		`D:/builds/app.dll`,
	}
	for _, p := range wantTrue {
		if !LooksLikeLocalPath(p) {
			t.Errorf("LooksLikeLocalPath(%q) = false, want true", p)
		}
	}

	wantFalse := []string{
		"",
		"torvalds/linux",
		"example.com",
		"https://example.com/path",
		"user@example.com",
		"CVE-2024-3094",
		"00:50:56:c0:00:08",
	}
	for _, p := range wantFalse {
		if LooksLikeLocalPath(p) {
			t.Errorf("LooksLikeLocalPath(%q) = true, want false", p)
		}
	}
}
