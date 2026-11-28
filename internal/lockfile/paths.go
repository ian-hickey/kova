package lockfile

import (
	"path/filepath"
	"runtime"
	"strings"
)

// ScopeCatalog marks a plugin marketplace catalog: the listing a harness downloads so the user
// can browse what is installable. Nothing in it is loaded by the agent until a plugin is
// installed, and installed plugins are pinned on their own, so catalog churn is inventory.
const ScopeCatalog = "catalog"

// HomeRel returns the slash-separated path of p below home, and whether p is inside home.
// Windows hands the same directory to a hook as `C:\Users\x` and `c:\Users\x` depending on who
// asked, so the comparison there ignores case and separator style; a key built from one spelling
// must equal the key built from the other.
func HomeRel(p, home string) (string, bool) {
	return homeRel(p, home, runtime.GOOS == "windows")
}

func homeRel(p, home string, windows bool) (string, bool) {
	if home == "" || p == "" {
		return "", false
	}
	norm := func(s string) string {
		if windows {
			s = strings.ReplaceAll(s, "\\", "/")
		} else {
			s = filepath.ToSlash(s)
		}
		return strings.TrimRight(s, "/")
	}
	pp, hh := norm(p), norm(home)
	if len(pp) <= len(hh) || pp[len(hh)] != '/' {
		return "", false
	}
	head := pp[:len(hh)]
	if head != hh && !(windows && strings.EqualFold(head, hh)) {
		return "", false
	}
	return pp[len(hh)+1:], true
}
