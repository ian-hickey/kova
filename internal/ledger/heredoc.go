package ledger

import (
	"regexp"
	"strings"
)

var heredocStart = regexp.MustCompile(`<<-?\s*(?:'([A-Za-z_][A-Za-z0-9_]*)'|"([A-Za-z_][A-Za-z0-9_]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))`)

// A heredoc piped into one of these is executed, so its body still counts as commands.
var heredocRuns = regexp.MustCompile(`(?:^|[\s;&|(])(?:sudo\s+)?(?:ba|z|da|k)?sh\b[^|;&]*$`)

// StripHeredocs removes the bodies of here-documents that are data, not commands: text written
// to a file (`cat > brief.json <<'EOF'`), a commit message, a prompt. An install command quoted
// inside such a body was never run. Bodies fed to a shell (`bash <<EOF`) are kept.
func StripHeredocs(cmd string) string {
	if !strings.Contains(cmd, "<<") {
		return cmd
	}
	lines := strings.Split(cmd, "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		out = append(out, line)
		m := heredocStart.FindStringSubmatchIndex(line)
		if m == nil || strings.Contains(line[:m[0]], "<<<") {
			continue
		}
		delim := ""
		for g := 1; g <= 3; g++ {
			if m[2*g] >= 0 {
				delim = line[m[2*g]:m[2*g+1]]
			}
		}
		end := -1
		for j := i + 1; j < len(lines); j++ {
			if strings.TrimSpace(lines[j]) == delim {
				end = j
				break
			}
		}
		if end < 0 {
			continue // unterminated: leave the rest alone
		}
		if heredocRuns.MatchString(line[:m[0]]) {
			continue // executed body: keep scanning it line by line
		}
		out = append(out, lines[end])
		i = end
	}
	return strings.Join(out, "\n")
}
