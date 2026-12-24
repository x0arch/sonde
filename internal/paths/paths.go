package paths

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

func isExistingDir(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func ExpandUserPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return s
	}
	if s == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return s
	}
	if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, "~\\") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, s[2:])
		}
	}
	return s
}

func LooksLikeLocalPath(s string) bool {
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, "./") ||
		strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, "~/") ||
		strings.HasPrefix(s, `.\`) ||
		strings.HasPrefix(s, `..\`) ||
		strings.HasPrefix(s, `~\`) ||
		strings.HasPrefix(s, `\\`) {
		return true
	}
	if len(s) >= 3 &&
		((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) &&
		s[1] == ':' && (s[2] == '/' || s[2] == '\\') {
		return true
	}
	return false
}

func resolveXDGDownloadFromConfig(home string) string {
	cfgHome := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	if cfgHome == "" {
		if home == "" {
			return ""
		}
		cfgHome = filepath.Join(home, ".config")
	}
	raw, err := os.ReadFile(filepath.Join(cfgHome, "user-dirs.dirs"))
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok || strings.TrimSpace(k) != "XDG_DOWNLOAD_DIR" {
			continue
		}
		val := strings.TrimSpace(v)
		val = strings.Trim(val, `"'`)
		if home != "" {
			val = strings.ReplaceAll(val, "${HOME}", home)
			val = strings.ReplaceAll(val, "$HOME", home)
		}
		val = ExpandUserPath(val)
		if val != "" {
			return filepath.Clean(val)
		}
	}
	return ""
}

// ResolveExportDir chooses the target directory for saved TUI reports:
//  1. $SONDE_EXPORT_DIR (created with 0700 if missing)
//  2. $XDG_DOWNLOAD_DIR (only if it already exists)
//  3. XDG_DOWNLOAD_DIR from $XDG_CONFIG_HOME/user-dirs.dirs (only if it already exists)
//  4. ~/Downloads, then ~/downloads (stat only; never creates ~/Downloads)
//  5. current directory "."
func ResolveExportDir() string {
	if envDir := strings.TrimSpace(os.Getenv("SONDE_EXPORT_DIR")); envDir != "" {
		dir := ExpandUserPath(envDir)
		if err := os.MkdirAll(dir, 0o700); err == nil && isExistingDir(dir) {
			return dir
		}
	}

	if xdgEnv := strings.TrimSpace(os.Getenv("XDG_DOWNLOAD_DIR")); xdgEnv != "" {
		dir := ExpandUserPath(xdgEnv)
		if isExistingDir(dir) {
			return dir
		}
	}

	home, _ := os.UserHomeDir()
	if xdgCfg := resolveXDGDownloadFromConfig(home); xdgCfg != "" && isExistingDir(xdgCfg) {
		return xdgCfg
	}

	if home != "" {
		for _, sub := range []string{"Downloads", "downloads"} {
			cand := filepath.Join(home, sub)
			if isExistingDir(cand) {
				return cand
			}
		}
	}

	return "."
}
