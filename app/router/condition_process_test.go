package router

import (
	"slices"
	"testing"
)

func TestNewProcessNameMatcher(t *testing.T) {
	names := []string{"self/", "curl", "Chrome.EXE", "/usr/bin/", "/usr/local/bin/Wget"}
	wantNames := []string{"curl", "Chrome"}
	wantPaths := []string{"/usr/local/bin/Wget"}
	if processNamesFoldCase {
		names = append(names, `C:\Tools\App.exe`)
		wantNames = []string{"curl", "chrome"}
		wantPaths = []string{"/usr/local/bin/wget", "c:/tools/app.exe"}
	}
	m := NewProcessNameMatcher(names)
	if !m.MatchXraySelf {
		t.Error("self/ did not match Xray itself")
	}
	if !slices.Equal(m.ProcessNames, wantNames) {
		t.Errorf("ProcessNames = %q, want %q", m.ProcessNames, wantNames)
	}
	if !slices.Equal(m.AbsPaths, wantPaths) {
		t.Errorf("AbsPaths = %q, want %q", m.AbsPaths, wantPaths)
	}
	if !slices.Equal(m.Folders, []string{"/usr/bin/"}) {
		t.Errorf("Folders = %q", m.Folders)
	}
}
