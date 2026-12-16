package evaluator

import (
	"reflect"
	"slices"
	"testing"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

func TestIdentityFileEvaluation(t *testing.T) {
	for _, tc := range []struct {
		name, input             string
		want                    []string
		declarations, gaps      int
		unresolved, provisional []int
	}{
		{name: "unset", input: "User demo\n"},
		{
			name: "order, scope, and parsed duplicates",
			input: "IdentityFile ./key\nHost other\nIdentityFile ignored\nHost demo\n" +
				"IdentityFile key\nIdentityFile \"./key\"\nIdentityFile ./dir/../key\nIdentityFile KEY\n",
			want: []string{"./key", "key", "./dir/../key", "KEY"}, declarations: 6,
		},
		{
			name: "inert special and dynamic values",
			input: "IdentityFile none\nIdentityFile ~/demo\nIdentityFile ${FIXTURE}/demo\n" +
				"IdentityFile %d/demo\nIdentityFile 'keys/my demo'\nIdentityFile none\n",
			want: []string{"none", "~/demo", "${FIXTURE}/demo", "%d/demo", "keys/my demo"}, declarations: 6,
			unresolved: []int{0, 1, 2, 3},
		},
		{
			name: "malformed retains known values and scope boundary",
			input: "IdentityFile first\nIdentityFile\nIdentityFile maybe\nHost demo\n" +
				"IdentityFile two arguments\nIdentityFile ''\nIdentityFile last\n",
			want: []string{"first", "last"}, declarations: 6, gaps: 4, provisional: []int{1},
		},
		{
			name:  "conditional duplicate after a known entry",
			input: "IdentityFile key\nMatch all\nIdentityFile key\n",
			want:  []string{"key"}, declarations: 2,
		},
		{
			name:  "conditional first occurrence can change ordering",
			input: "Match all\nIdentityFile key\nHost demo\nIdentityFile first\nIdentityFile key\n",
			want:  []string{"first", "key"}, declarations: 3, gaps: 1, provisional: []int{0, 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := events(tc.input)
			r := Evaluate("demo", input)
			list := r.IdentityFile
			if len(list.Declarations) != tc.declarations || len(list.Gaps) != tc.gaps ||
				list.Incomplete != (tc.gaps != 0) || len(list.Values) != len(tc.want) {
				t.Fatalf("identity list: %+v", list)
			}
			for i, v := range list.Values {
				if v.Value != tc.want[i] || v.Unresolved != slices.Contains(tc.unresolved, i) ||
					v.Provisional != slices.Contains(tc.provisional, i) || v.Record.Arguments[0] != v.Value ||
					v.Source.ID != "root" || v.Record.Location.Line != v.EventIndex+1 {
					t.Errorf("value %d: %+v", i, v)
				}
			}
			if !reflect.DeepEqual(r, Evaluate("demo", input)) {
				t.Fatal("evaluation was nondeterministic")
			}
		})
	}
}

func TestIdentityFileGapPosition(t *testing.T) {
	for _, tc := range []struct {
		name     string
		position int
		scope    config.Scope
	}{
		{"before", 0, config.Scope{Kind: config.GlobalScope}},
		{"between", 1, config.Scope{Kind: config.GlobalScope}},
		{"after", 2, config.Scope{Kind: config.GlobalScope}},
		{"inactive", 1, config.Scope{Kind: config.HostScope, Arguments: []string{"other"}}},
		{"unknown", 1, config.Scope{Kind: config.MatchScope}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := config.Location{Source: "include", Line: 8}
			source := config.Source{ID: "include", IncludeChain: []config.Location{{Source: "root", Line: 2}}}
			input := slices.Insert(events("IdentityFile first\nIdentityFile second\n"), tc.position,
				Event{Missing: true, Scope: tc.scope, Source: source, Record: config.Record{Location: at}})
			r := Evaluate("demo", input)
			active := tc.name != "inactive"
			list := r.IdentityFile
			if !r.Incomplete || list.Incomplete != active || len(list.Values) != 2 {
				t.Fatalf("gap effect: %+v", r)
			}
			for i, v := range list.Values {
				if v.Provisional != (active && i >= tc.position) || v.Unresolved {
					t.Errorf("value %d: %+v", i, v)
				}
			}
			if active {
				if len(list.Gaps) != 1 || list.Gaps[0].EventIndex != tc.position ||
					list.Gaps[0].Record.Location != at || !reflect.DeepEqual(list.Gaps[0].Source, source) {
					t.Fatalf("gap provenance: %+v", list.Gaps)
				}
			} else if len(list.Gaps) != 0 {
				t.Fatalf("inactive gap recorded: %+v", list.Gaps)
			}
		})
	}
}

func TestProxySelection(t *testing.T) {
	for _, tc := range []struct {
		name, input, directive, value     string
		count                             int
		disabled, unresolved, provisional bool
	}{
		{"command first", "ProxyCommand example-command  %h 'two words'\nProxyJump jump\n", "proxycommand", "", 2, false, true, false},
		{"jump first", "ProxyJump jump\nProxyCommand example-command\n", "proxyjump", "jump", 2, false, false, false},
		{"repeat jumps", "ProxyJump jump\nProxyJump later\n", "proxyjump", "jump", 2, false, false, false},
		{"repeat commands", "ProxyCommand example-command\nProxyCommand none\n", "proxycommand", "example-command", 2, false, true, false},
		{"disable command", "ProxyCommand = none\nProxyJump jump\n", "proxycommand", "none", 2, true, false, false},
		{"disable jump", "ProxyJump none\nProxyCommand example-command\n", "proxyjump", "none", 2, true, false, false},
		{"quoted command", "ProxyCommand 'none'\nProxyJump jump\n", "proxycommand", "none", 2, false, true, false},
		{"case variant", "ProxyJump NONE\nProxyJump jump\n", "proxyjump", "NONE", 2, false, true, false},
		{"complex jump", "ProxyJump user@jump:22,other\nProxyJump jump\n", "proxyjump", "user@jump:22,other", 2, false, true, false},
		{"unsupported arity", "ProxyJump jump other\nProxyCommand none\n", "proxyjump", "", 2, false, true, false},
		{"malformed first", "ProxyJump\nHost demo\nProxyCommand none\n", "proxycommand", "none", 2, true, false, true},
		{"global first", "ProxyJump global\nHost demo\nProxyJump host\n", "proxyjump", "global", 2, false, false, false},
		{"inactive host", "Host other\nProxyCommand none\nHost demo\nProxyJump jump\n", "proxyjump", "jump", 2, false, false, false},
		{"unknown before", "Match all\nProxyCommand none\nHost demo\nProxyJump jump\n", "proxyjump", "jump", 2, false, false, true},
		{"unknown only", "Match all\nProxyCommand none\n", "", "", 1, false, false, true},
		{"unset", "Host other\nProxyJump ignored\n", "", "", 1, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := events(tc.input)
			r := Evaluate("demo", input)
			p := r.Proxy
			if len(p.Declarations) != tc.count || p.Disabled != tc.disabled ||
				p.Uncertain != (tc.unresolved || tc.provisional) || (p.Selected != nil) != (tc.directive != "") {
				t.Fatalf("selection: %+v", p)
			}
			if v := p.Selected; v != nil && (v.Record.NormalizedKeyword != tc.directive || v.Value != tc.value ||
				v.Unresolved != tc.unresolved || v.Provisional != tc.provisional || v.Source.ID != "root" ||
				v.Record.Raw != input[v.EventIndex].Record.Raw) {
				t.Fatalf("winner: %+v", v)
			}
			for _, d := range p.Declarations {
				if d.Record.Raw != input[d.EventIndex].Record.Raw || d.Source.ID != "root" {
					t.Errorf("declaration provenance: %+v", d)
				}
			}
		})
	}
}

func TestAdditionalPassUncertainty(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		pass        bool
	}{
		{"explicit no", "CanonicalizeHostname NO\nCanonicalizeHostname yes\n", false},
		{"explicit yes", "CanonicalizeHostname yes\nCanonicalizeHostname no\n", true},
		{"always", "CanonicalizeHostname always\n", true},
		{"unsupported", "CanonicalizeHostname %value\n", true},
		{"confirmed inactive", "Host other\nCanonicalizeHostname yes\nHost demo\nCanonicalizeHostname no\n", false},
		{"unknown active canonical request", "Match all\nCanonicalizeHostname yes\nHost demo\nCanonicalizeHostname no\n", true},
		{"only possible no", "Match all\nCanonicalizeHostname no\n", false},
		{"possible no before active yes", "Match all\nCanonicalizeHostname no\nHost demo\nCanonicalizeHostname yes\n", true},
		{"canonical Match", "CanonicalizeHostname no\nMatch canonical host other\n", true},
		{"negated final Match", "Match !final\n", true},
		{"ordinary Match operand", "Match host final exec 'canonical'\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := "User demo\nIdentityFile key\nProxyJump jump\n" + tc.input
			r := Evaluate("demo", events(input))
			if (len(r.PassConditions) != 0) != tc.pass || r.Values["user"].Provisional != tc.pass ||
				r.Values["user"].Unresolved != tc.pass || r.Uncertain["port"] != tc.pass ||
				r.IdentityFile.Incomplete != tc.pass || r.IdentityFile.Values[0].Provisional != tc.pass ||
				r.Proxy.Uncertain != tc.pass || r.Proxy.Selected.Provisional != tc.pass ||
				r.Incomplete || (tc.pass && !r.Unsupported) {
				t.Fatalf("additional pass effect: %+v", r)
			}
		})
	}
}
