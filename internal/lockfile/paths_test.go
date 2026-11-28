package lockfile

import "testing"

func TestHomeRel(t *testing.T) {
	cases := []struct {
		p, home string
		win     bool
		rel     string
		ok      bool
	}{
		{"/Users/a/proj/CLAUDE.md", "/Users/a", false, "proj/CLAUDE.md", true},
		{"/Users/ab/proj", "/Users/a", false, "", false},
		{"/Users/a", "/Users/a", false, "", false},
		{"/users/a/x", "/Users/a", false, "", false}, // case matters off Windows
		{`C:\Users\Ian\ws\CLAUDE.md`, `C:\Users\Ian`, true, "ws/CLAUDE.md", true},
		{`c:\Users\Ian\ws\CLAUDE.md`, `C:\Users\Ian`, true, "ws/CLAUDE.md", true},
		{`c:/Users/Ian/ws/CLAUDE.md`, `C:\Users\Ian`, true, "ws/CLAUDE.md", true},
		{`C:\Users\Ianx\ws`, `C:\Users\Ian`, true, "", false},
		{"", "/Users/a", false, "", false},
	}
	for _, c := range cases {
		rel, ok := homeRel(c.p, c.home, c.win)
		if rel != c.rel || ok != c.ok {
			t.Errorf("homeRel(%q,%q,win=%v) = %q,%v want %q,%v", c.p, c.home, c.win, rel, ok, c.rel, c.ok)
		}
	}
}

// A marketplace catalog refresh is inventory; hidden Unicode in it is still loud; an installed
// plugin keeps its medium.
func TestCatalogChangesAreInfo(t *testing.T) {
	cat := func(hash string, flags ...string) *Entry {
		return &Entry{Type: TypePlugin, Harness: HarnessClaudeCode, Name: "marketplace:official", Scope: ScopeCatalog, Hash: hash, Flags: flags}
	}
	key := Key(HarnessClaudeCode, TypePlugin, "marketplace:official")
	old := cat("sha256:a")
	old.Scope = "user" // pinned before catalogs had their own scope
	ch := Diff(map[string]*Entry{key: old}, map[string]*Entry{key: cat("sha256:b", "suspicious_content")}, nil)
	if len(ch) != 1 || ch[0].Severity != SevInfo || ch[0].Kind != ChangeModified {
		t.Fatalf("catalog update should be info artifact_modified, got %+v", ch)
	}
	ch = Diff(map[string]*Entry{}, map[string]*Entry{key: cat("sha256:b", "suspicious_content")}, nil)
	if len(ch) != 1 || ch[0].Severity != SevInfo {
		t.Fatalf("new catalog should be info, got %+v", ch)
	}
	ch = Diff(map[string]*Entry{key: old}, map[string]*Entry{key: cat("sha256:b", "unicode_tags")}, nil)
	if len(ch) != 1 || ch[0].Severity != SevCritical {
		t.Fatalf("hidden Unicode stays critical even in a catalog, got %+v", ch)
	}
	// Catalog pins are machine-wide: a vanished one is reported from any project.
	ch = Diff(map[string]*Entry{key: cat("sha256:a")}, map[string]*Entry{}, nil)
	if len(ch) != 1 || ch[0].Kind != ChangeRemoved {
		t.Fatalf("removed catalog should be seen from anywhere, got %+v", ch)
	}
	pk := Key(HarnessClaudeCode, TypePlugin, "datadog@official")
	p := &Entry{Type: TypePlugin, Harness: HarnessClaudeCode, Name: "datadog@official", Scope: "user", Hash: "sha256:a"}
	l := &Entry{Type: TypePlugin, Harness: HarnessClaudeCode, Name: "datadog@official", Scope: "user", Hash: "sha256:b"}
	if ch = Diff(map[string]*Entry{pk: p}, map[string]*Entry{pk: l}, nil); len(ch) != 1 || ch[0].Severity != SevMedium {
		t.Fatalf("an installed plugin change stays medium, got %+v", ch)
	}
}
