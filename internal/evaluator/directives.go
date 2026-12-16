package evaluator

import (
	"strings"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

// Declaration preserves a configured occurrence, including inactive and losing
// declarations. Activity describes the initial pass for the supplied alias.
type Declaration struct {
	Evidence
	Activity Activity
}

type IdentityList struct {
	Values       []Value
	Declarations []Declaration
	// Gaps are positioned potential changes to membership, order or provenance.
	// A path that needs materialisation can still be a definite list member.
	Gaps       []Evidence
	Incomplete bool
}

func (l *IdentityList) addGap(at Evidence) {
	l.Incomplete = true
	l.Gaps = append(l.Gaps, at)
}

func (l *IdentityList) add(e Event, index int, activity Activity, seen map[string]bool) (unsupported bool) {
	at := evidence(e, index)
	l.Declarations = append(l.Declarations, Declaration{at, activity})
	if activity == Inactive || e.Record.Malformed {
		return false
	}
	path, valid := singleArgument(e.Record.Arguments)
	if !valid {
		l.addGap(at)
		return true
	}
	if seen[path] {
		return false
	}
	if activity == Unknown {
		l.addGap(at)
		return false
	}
	seen[path] = true
	unresolved := strings.EqualFold(path, "none") || path[0] == '~' || strings.ContainsAny(path, "%$")
	l.Values = append(l.Values, Value{Value: path, Evidence: at, Unresolved: unresolved, Provisional: l.Incomplete})
	return unresolved
}

// ProxySelection represents a single first-obtained slot. Selected is the
// first known applicable candidate, including a disabling or unresolved value.
// Uncertain reports a possibly different winner or an unresolved selection.
type ProxySelection struct {
	Selected     *Value
	Declarations []Declaration
	Disabled     bool // The known candidate explicitly disables proxying.
	Uncertain    bool
}

func (p *ProxySelection) add(e Event, index int, activity Activity) (unsupported bool) {
	at := evidence(e, index)
	p.Declarations = append(p.Declarations, Declaration{at, activity})
	if activity == Inactive || p.Selected != nil || e.Record.Malformed {
		return false
	}
	if activity == Unknown {
		p.Uncertain = true
		return false
	}
	argument, single := singleArgument(e.Record.Arguments)
	disabled := single && argument == "none"
	var resolved bool
	switch e.Record.NormalizedKeyword {
	case "proxyjump":
		resolved = disabled || (single && literalJumpAlias(argument))
	case "proxycommand":
		// Command arguments can have shell quoting and comments. The raw
		// remainder is authoritative here, and is retained in Record.Raw.
		disabled = disabled && bareProxyNone(e.Record)
		resolved = disabled
	}
	p.Selected = &Value{Value: argument, Evidence: at, Unresolved: !resolved, Provisional: p.Uncertain}
	p.Disabled = disabled
	p.Uncertain = p.Uncertain || !resolved
	return !resolved
}

func singleArgument(args []string) (string, bool) {
	if len(args) != 1 || args[0] == "" {
		return "", false
	}
	return args[0], true
}

func literalJumpAlias(s string) bool {
	if strings.EqualFold(s, "none") || strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func bareProxyNone(r config.Record) bool {
	tail := strings.TrimSpace(r.Raw)
	if len(tail) < len(r.Keyword) {
		return false
	}
	tail = strings.TrimSpace(tail[len(r.Keyword):])
	tail = strings.TrimSpace(strings.TrimPrefix(tail, "="))
	return tail == "none"
}

func matchRequestsPass(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(strings.TrimPrefix(args[i], "!")) {
		case "canonical", "final":
			return true
		case "exec", "host", "originalhost", "user", "localuser", "localnetwork", "tagged", "command", "sessiontype", "version":
			i++ // The following token is an operand, even if it reads "final".
		}
	}
	return false
}

func (r *Result) markPassUncertainty() {
	r.Unsupported = true
	for _, n := range names {
		r.Uncertain[n] = true
		if v, ok := r.Values[n]; ok {
			v.Unresolved = true
			v.Provisional = true
			r.Values[n] = v
		}
	}
	for i := range r.IdentityFile.Values {
		r.IdentityFile.Values[i].Provisional = true
	}
	r.IdentityFile.Incomplete = true
	if r.Proxy.Selected != nil {
		r.Proxy.Selected.Provisional = true
	}
	r.Proxy.Uncertain = true
}
