package evaluator

import (
	"reflect"
	"testing"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

func TestMatchHost(t *testing.T) {
	for _, tc := range []struct {
		host         string
		patterns     []string
		match, valid bool
	}{
		{"demo", []string{"demo"}, true, true}, {"DEMO", []string{"demo"}, false, true},
		{"lab-12", []string{"other", "lab-??"}, true, true}, {"lab-x", []string{"lab-*", "!lab-x"}, false, true},
		{"lab-y", []string{"lab-*", "!lab-x"}, true, true}, {"lab-y", []string{"!lab-x"}, false, true},
		{"a", []string{"!"}, false, false}, {"a", []string{"[a]"}, false, false},
	} {
		got, ok := MatchHost(tc.host, tc.patterns)
		if got != tc.match || ok != tc.valid {
			t.Errorf("%q %q: %v %v", tc.host, tc.patterns, got, ok)
		}
	}
}
func events(text string) []Event {
	src := config.Source{ID: "root"}
	parsed := config.Parse(config.Lex(src, []byte(text)))
	var out []Event
	for _, d := range parsed.Directives {
		out = append(out, Event{Record: d.Record, Scope: parsed.Scopes[d.Scope], Source: src})
	}
	return out
}
func TestEvaluationPrecedenceAndUncertainty(t *testing.T) {
	tests := []struct {
		name, text string
		want       string
		uncertain  bool
	}{
		{"global first", "User global\nHost demo\n User later\n", "global", false},
		{"matching repeated", "Host other\n User no\nHost d*\n User first\nHost demo\n User second\n", "first", false},
		{"match before", "Match all\n User maybe\nHost demo\n User known\n", "known", true},
		{"match after", "User known\nMatch all\n User maybe\n", "known", false},
		{"malformed first", "User\nHost demo\n User known\n", "known", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Evaluate("demo", events(tt.text))
			v := r.Values["user"]
			if v.Value != tt.want || v.Unresolved != tt.uncertain {
				t.Fatalf("%+v", r)
			}
			if !reflect.DeepEqual(r, Evaluate("demo", events(tt.text))) {
				t.Fatal("nondeterministic")
			}
		})
	}
}
func TestMissingAndUnsupportedValues(t *testing.T) {
	for _, tt := range []struct {
		name       string
		es         []Event
		unresolved bool
	}{
		{"missing before", append([]Event{{Missing: true, Scope: config.Scope{Kind: config.GlobalScope}}}, events("Port 22\n")...), true},
		{"missing after", append(events("Port 22\n"), Event{Missing: true, Scope: config.Scope{Kind: config.GlobalScope}}), false},
		{"invalid first", events("Port bad\nPort 22\n"), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := Evaluate("demo", tt.es)
			if r.Values["port"].Unresolved != tt.unresolved {
				t.Fatalf("%+v", r)
			}
		})
	}
}
func TestScalarValidation(t *testing.T) {
	for _, tt := range []struct {
		name, value, want string
		ok                bool
	}{
		{"port", "00022", "22", true}, {"port", "0", "", false}, {"port", "65536", "", false},
		{"connecttimeout", "1m", "", false}, {"forwardagent", "YES", "yes", true},
		{"stricthostkeychecking", "accept-new", "accept-new", true}, {"hostname", "%h", "", false},
	} {
		got, ok := scalar(tt.name, []string{tt.value})
		if got != tt.want || ok != tt.ok {
			t.Errorf("%s %s: %q %v", tt.name, tt.value, got, ok)
		}
	}
}
func TestProvenanceAndInactiveInclude(t *testing.T) {
	es := events("Host other\nUser no\nHost demo\nUser yes\n")
	es[3].Source = config.Source{ID: "child", IncludeChain: []config.Location{{Source: "root", Line: 2}}}
	r := Evaluate("demo", es)
	v := r.Values["user"]
	if v.Value != "yes" || v.Source.ID != "child" || len(v.Source.IncludeChain) != 1 || v.Record.Location.Line != 4 {
		t.Fatalf("%+v", v)
	}
	if ScopeActivity("demo", config.Scope{Kind: config.HostScope, Arguments: []string{"demo"}}, Inactive) != Inactive {
		t.Fatal("inactive parent")
	}
}
