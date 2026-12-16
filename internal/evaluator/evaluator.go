// Package evaluator evaluates supplied configuration events without I/O.
package evaluator

import (
	"strconv"
	"strings"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

// MatchHost implements the case-sensitive byte-oriented OpenSSH Host pattern
// subset. The second return value is false for unsupported patterns.
func MatchHost(host string, patterns []string) (bool, bool) {
	if len(patterns) == 0 {
		return false, false
	}
	positive, veto := false, false
	for _, p := range patterns {
		neg := strings.HasPrefix(p, "!")
		if neg {
			p = p[1:]
		}
		if p == "" || strings.ContainsAny(p, "[]\\,\x00") {
			return false, false
		}
		if wildcard(host, p) {
			if neg {
				veto = true
			} else {
				positive = true
			}
		}
	}
	return positive && !veto, true
}
func wildcard(s, p string) bool {
	i, j, star, mark := 0, 0, -1, 0
	for i < len(s) {
		if j < len(p) && (p[j] == '?' || p[j] == s[i]) {
			i++
			j++
			continue
		}
		if j < len(p) && p[j] == '*' {
			star = j
			j++
			mark = i
			continue
		}
		if star >= 0 {
			mark++
			i = mark
			j = star + 1
			continue
		}
		return false
	}
	for j < len(p) && p[j] == '*' {
		j++
	}
	return j == len(p)
}

// Activity expresses whether an event's enclosing Include can apply.
type Activity uint8

const (
	Active Activity = iota
	Inactive
	Unknown
)

// Event is an ordered occurrence. A missing event represents unprocessed input
// at that point, with its possible activity supplied by the traversal.
type Event struct {
	Record     config.Record
	Scope      config.Scope
	Source     config.Source
	Enclosing  Activity
	Missing    bool
	Invalid    bool // Diagnostic without a directive or missing input.
	Incomplete bool // Traversal reported an incomplete operation without missing input at this event.
}
type Value struct {
	Value string
	Evidence
	Unresolved  bool // Unsupported value, or a provisional scalar in the legacy scalar view.
	Provisional bool // Earlier input, conditional activity or another pass can change the selection.
}

// Evidence identifies an occurrence even when the same Include site and file
// are visited more than once. EventIndex orders declarations and gaps together.
type Evidence struct {
	Record     config.Record
	Source     config.Source
	EventIndex int
}

type Result struct {
	Values       map[string]Value
	Uncertain    map[string]bool // Scalar settings only.
	IdentityFile IdentityList
	Proxy        ProxySelection
	// PassConditions records potentially applicable requests for another
	// configuration pass. Initial Host matching is provisional when nonempty.
	PassConditions []Evidence
	Incomplete     bool // Source traversal did not complete.
	Unsupported    bool // Evaluation encountered unsupported input or conditions.
}

var names = []string{"hostname", "user", "port", "identitiesonly", "forwardagent", "serveraliveinterval", "serveralivecountmax", "connecttimeout", "stricthostkeychecking"}

// Evaluate consumes events in encounter order, with Include inheritance and
// restoration already represented in each event's Scope and Enclosing fields.
func Evaluate(host string, events []Event) Result {
	out := Result{Values: map[string]Value{}, Uncertain: map[string]bool{}}
	identitySeen := map[string]bool{}
	canonicalEstablished := false
	obscure := func(e Event, index int) {
		for _, n := range names {
			if _, ok := out.Values[n]; !ok {
				out.Uncertain[n] = true
			}
		}
		out.IdentityFile.addGap(evidence(e, index))
		if out.Proxy.Selected == nil {
			out.Proxy.Uncertain = true
		}
	}
	for index, e := range events {
		out.Incomplete = out.Incomplete || e.Incomplete
		if e.Invalid {
			out.Unsupported = true
			continue
		}
		a := e.Enclosing
		if a > Unknown {
			a = Unknown
			out.Unsupported = true
		}
		if a != Inactive {
			switch e.Scope.Kind {
			case config.GlobalScope:
			case config.HostScope:
				match, valid := MatchHost(host, e.Scope.Arguments)
				if !valid {
					a = Unknown
					out.Unsupported = true
				} else if !match {
					a = Inactive
				}
			case config.MatchScope, config.UncertainScope:
				a = Unknown
				out.Unsupported = true
			default:
				a = Unknown
				out.Unsupported = true
			}
		}
		if e.Missing {
			out.Incomplete = true
			if a != Inactive {
				obscure(e, index)
			}
			continue
		}
		r := e.Record
		if r.Malformed {
			out.Unsupported = true
			if a != Inactive {
				obscure(e, index)
			}
		}
		n := r.NormalizedKeyword
		switch n {
		case "identityfile":
			if out.IdentityFile.add(e, index, a, identitySeen) && a != Inactive {
				out.Unsupported = true
			}
			continue
		case "proxyjump", "proxycommand":
			if out.Proxy.add(e, index, a) {
				out.Unsupported = true
			}
			continue
		case "canonicalizehostname":
			if a != Inactive && !canonicalEstablished {
				no := !r.Malformed && len(r.Arguments) == 1 && strings.EqualFold(r.Arguments[0], "no")
				if !no {
					out.PassConditions = append(out.PassConditions, evidence(e, index))
				}
				canonicalEstablished = a == Active && !r.Malformed
			}
			continue
		case "match":
			if a != Inactive && matchRequestsPass(r.Arguments) {
				out.PassConditions = append(out.PassConditions, evidence(e, index))
			}
			continue
		case "host", "include":
			continue
		}
		if r.Malformed {
			continue
		}
		if !isScalar(n) {
			out.Unsupported = true
			continue
		}
		if a == Inactive {
			continue
		}
		if _, ok := out.Values[n]; ok {
			continue
		}
		if a == Unknown {
			out.Uncertain[n] = true
			continue
		}
		value, ok := scalar(n, r.Arguments)
		out.Values[n] = Value{Value: value, Evidence: evidence(e, index),
			Unresolved: !ok || out.Uncertain[n], Provisional: out.Uncertain[n]}
		if !ok {
			out.Unsupported = true
			out.Uncertain[n] = true
		}
	}
	if len(out.PassConditions) != 0 {
		out.markPassUncertainty()
	}
	return out
}

func evidence(e Event, index int) Evidence {
	r, source := e.Record, e.Source
	r.Arguments = append([]string(nil), r.Arguments...)
	source.IncludeChain = append([]config.Location(nil), source.IncludeChain...)
	return Evidence{Record: r, Source: source, EventIndex: index}
}
func isScalar(s string) bool {
	for _, n := range names {
		if s == n {
			return true
		}
	}
	return false
}
func scalar(n string, args []string) (string, bool) {
	if len(args) != 1 || args[0] == "" {
		return "", false
	}
	v := args[0]
	switch n {
	case "hostname", "user":
		if strings.ContainsAny(v, "%$~") {
			return "", false
		}
		return v, true
	case "port", "serveraliveinterval", "serveralivecountmax", "connecttimeout":
		for _, c := range v {
			if c < '0' || c > '9' {
				return "", false
			}
		}
		x, err := strconv.ParseUint(v, 10, 31)
		if err != nil || (n == "port" && (x == 0 || x > 65535)) {
			return "", false
		}
		return strconv.FormatUint(x, 10), true
	case "identitiesonly", "forwardagent":
		v = strings.ToLower(v)
		return v, v == "yes" || v == "no"
	case "stricthostkeychecking":
		v = strings.ToLower(v)
		return v, v == "yes" || v == "no" || v == "ask" || v == "accept-new"
	}
	return "", false
}

// ScopeActivity combines lexical scope with the enclosing Include condition.
func ScopeActivity(host string, scope config.Scope, enclosing Activity) Activity {
	if enclosing == Inactive {
		return Inactive
	}
	switch scope.Kind {
	case config.GlobalScope:
		return enclosing
	case config.HostScope:
		matches, valid := MatchHost(host, scope.Arguments)
		if !valid {
			return Unknown
		}
		if !matches {
			return Inactive
		}
		return enclosing
	default:
		return Unknown
	}
}
