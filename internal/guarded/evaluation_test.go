package guarded

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
	"github.com/k-dawg23/ssh-config-explorer/internal/evaluator"
)

func TestEvaluationInputIncludeScopeAndProvenance(t *testing.T) {
	root := config.Source{ID: "root"}
	loc := config.Location{Source: "root", Line: 2}
	child := config.Source{ID: "child", IncludeChain: []config.Location{loc}}
	w := WalkResult{
		Occurrences: []Occurrence{{Source: root, Parent: -1}, {Source: child, Parent: 0}},
		Scopes:      []config.Scope{{Kind: config.GlobalScope}, {Kind: config.HostScope, Arguments: []string{"other"}}, {Kind: config.HostScope, Arguments: []string{"demo"}}},
		Directives: []WalkDirective{
			{Directive: config.Directive{Record: config.Record{NormalizedKeyword: "include", Location: loc}, Scope: 1, Include: true}, Occurrence: 0},
			{Directive: config.Directive{Record: config.Record{NormalizedKeyword: "user", Arguments: []string{"child"}}, Scope: 2}, Occurrence: 1},
			{Directive: config.Directive{Record: config.Record{NormalizedKeyword: "user", Arguments: []string{"parent"}}, Scope: 2}, Occurrence: 0},
		},
	}
	r := evaluator.Evaluate("demo", w.EvaluationInput("demo"))
	if r.Values["user"].Value != "parent" {
		t.Fatalf("inactive child: %+v", r)
	}
	w.Scopes[1].Arguments = []string{"demo"}
	r = evaluator.Evaluate("demo", w.EvaluationInput("demo"))
	v := r.Values["user"]
	if v.Value != "child" || v.Source.ID != "child" || len(v.Source.IncludeChain) != 1 {
		t.Fatalf("active child: %+v", v)
	}
	w.Incomplete = true
	r = evaluator.Evaluate("demo", w.EvaluationInput("demo"))
	if !r.Values["user"].Unresolved {
		t.Fatal("incomplete walk must be provisional")
	}
}

func evaluatedValue(t *testing.T, r evaluator.Result, name, want string, unresolved bool) evaluator.Value {
	t.Helper()
	v, ok := r.Values[name]
	if !ok || v.Value != want || v.Unresolved != unresolved {
		t.Fatalf("%s = %+v, want %q (unresolved=%t)", name, v, want, unresolved)
	}
	return v
}

func TestTraversalEvaluationOrdering(t *testing.T) {
	for _, tc := range []struct {
		name, input, user      string
		incomplete, unresolved bool
	}{
		{"complete", "User global\nHost demo\nUser host\nPort 2200\nHost *\nPort 22\n", "global", false, false},
		{"before", "Include %unsupported\nUser known\n", "known", true, true},
		{"after", "User known\nInclude %unsupported\n", "known", true, false},
		{"inactive", "Host other\nInclude %unsupported\nHost demo\nUser known\n", "known", true, false},
		{"match", "Port 22\nMatch all\nInclude %unsupported\nHost demo\nUser known\n", "known", true, true},
		{"malformed", "Port 22\nHost \"broken\nInclude %unsupported\nHost demo\nUser known\n", "known", true, true},
		{"invalid comment", "# bad\x00comment\nUser known\n", "known", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newSuppliedWalk(t, tc.input).run()
			r := evaluator.Evaluate("demo", w.EvaluationInput("demo"))
			evaluatedValue(t, r, "user", tc.user, tc.unresolved)
			if r.Incomplete != tc.incomplete || w.Incomplete != tc.incomplete {
				t.Fatalf("incomplete: walk=%t, evaluation=%+v", w.Incomplete, r)
			}
			switch tc.name {
			case "complete":
				evaluatedValue(t, r, "port", "2200", false)
			case "match", "malformed":
				evaluatedValue(t, r, "port", "22", false)
				if !r.Unsupported {
					t.Fatal("unknown scope did not mark evaluation unsupported")
				}
			case "invalid comment":
				if !r.Unsupported {
					t.Fatal("invalid comment did not mark evaluation unsupported")
				}
			}
		})
	}
}

func TestTraversalEvaluationMixedArguments(t *testing.T) {
	f := newSuppliedWalk(t, "Include first pending denied revoked missing repeat repeat\nUser parent\nPort 22\n")
	root := f.req.Path
	first := f.file(t, "first", "User included\n")
	f.file(t, "pending", "User inaccessible\n")
	denied := f.file(t, "denied", "Port 9000\n")
	revoked := f.file(t, "revoked", "Port 9001\n")
	repeat := f.file(t, "repeat", "Host other\nPort 9002\n")
	dir := f.ssh
	grant := grantDirectory(t, f.d.session, dir)
	f.grants[dir] = grant
	for _, path := range []string{first, repeat} {
		approveOne(t, f.d.session, f.review(t, path, root, 1, grant))
	}
	f.review(t, filepath.Join(dir, "pending"), root, 1, grant)
	d := f.review(t, denied, root, 1, grant)
	v := f.review(t, revoked, root, 1, grant)
	approveOne(t, f.d.session, v)
	for ticket, status := range map[Review]Status{d: Denied, v: Expired} {
		if err := f.d.session.Revoke(ticket, status); err != nil {
			t.Fatal(err)
		}
	}
	w := f.run()
	events := w.EvaluationInput("demo")
	r := evaluator.Evaluate("demo", events)
	winner := evaluatedValue(t, r, "user", "included", false)
	evaluatedValue(t, r, "port", "22", true)
	if winner.Record.Location != originFor(first, 1) ||
		!reflect.DeepEqual(winner.Source.IncludeChain, []config.Location{originFor(root, 1)}) {
		t.Fatalf("winner provenance: %+v", winner)
	}
	wantVisits := []config.SourceID{config.SourceID(root), config.SourceID(first), config.SourceID(repeat), config.SourceID(repeat)}
	if !reflect.DeepEqual(f.visited, wantVisits) || !r.Incomplete || !walkHas(w, "include_missing") || !walkHas(w, string(Pending)) ||
		!walkHas(w, string(Denied)) || !walkHas(w, string(Expired)) {
		t.Fatalf("mixed outcomes: visits=%v diagnostics=%+v result=%+v", f.visited, w.Diagnostics, r)
	}
	if len(events) != 12 || events[1].Record.Location != originFor(first, 1) {
		t.Fatalf("unexpected event order: %+v", events)
	}
	for _, issue := range events[2:6] {
		if !issue.Missing || issue.Record.Location != originFor(root, 1) || issue.Source.ID != config.SourceID(root) {
			t.Fatalf("missing candidate provenance or order: %+v", issue)
		}
	}
	f.visited = nil
	again := f.run().EvaluationInput("demo")
	if !reflect.DeepEqual(events, again) || !reflect.DeepEqual(r, evaluator.Evaluate("demo", again)) {
		t.Fatal("identical walks produced different events or results")
	}
}

func TestTraversalEvaluationClassifiedEarlyStop(t *testing.T) {
	d, _, root, req, _ := discoveryFixture(t)
	writeFixture(t, req.Path, "User first\nHost other\nInclude candidate\nHost demo\nPort 22\n")
	d.budget.used[FileAttempts] = MaxFileAttempts - 1
	w := d.walkClassified(root, req, nil, nil)
	events := w.EvaluationInput("demo")
	r := evaluator.Evaluate("demo", events)
	evaluatedValue(t, r, "user", "first", false)
	if !r.Incomplete || !r.Uncertain["port"] || len(r.Values) != 1 || !walkHas(w, "include_budget_exhausted") {
		t.Fatalf("stopped classified traversal: %+v %+v", w, r)
	}
	tail := events[len(events)-1]
	if !tail.Missing || tail.Record.Location != originFor(req.Path, 4) || tail.Scope.Kind != config.GlobalScope {
		t.Fatalf("classified unread suffix: %+v", tail)
	}
}

func TestTraversalEvaluationNestedScope(t *testing.T) {
	f := newSuppliedWalk(t, "Host demo\nInclude child sibling\nPort 22\n")
	root := f.req.Path
	child := f.file(t, "child", "Include grand\nHost other\nPort 9000\n")
	grand := f.file(t, "grand", "User nested\nInclude %unsupported\n")
	sibling := f.file(t, "sibling", "HostName sibling\n")
	f.approve(t, child, root, 2)
	f.approve(t, grand, child, 1)
	f.approve(t, sibling, root, 2)
	w := f.run()
	events := w.EvaluationInput("demo")
	r := evaluator.Evaluate("demo", events)
	evaluatedValue(t, r, "user", "nested", false)
	evaluatedValue(t, r, "hostname", "sibling", true)
	evaluatedValue(t, r, "port", "22", true)
	index := slices.IndexFunc(events, func(e evaluator.Event) bool { return e.Missing })
	wantChain := []config.Location{originFor(root, 2), originFor(child, 1)}
	if index < 0 || events[index].Record.Location != originFor(grand, 2) ||
		!reflect.DeepEqual(events[index].Source.IncludeChain, wantChain) ||
		events[index].Scope.Kind != config.HostScope || events[index].Enclosing != evaluator.Active {
		t.Fatalf("nested issue provenance, scope or gate: %+v", events)
	}
}

func TestTraversalEvaluationIdentityAndProxy(t *testing.T) {
	f := newSuppliedWalk(t, "IdentityFile ./root-key\nHost demo\nInclude child missing child\n"+
		"IdentityFile ./tail-key\nProxyCommand example-command %h\n"+
		"Host other\nInclude %unsupported\nIdentityFile ./ignored-key\n")
	root := f.req.Path
	child := f.file(t, "child", "IdentityFile ./child-key\nInclude grand\nHost other\nIdentityFile ./ignored-child-key\n")
	grand := f.file(t, "grand", "ProxyJump relay\nIdentityFile ./grand-key\n")
	f.approve(t, child, root, 3)
	f.approve(t, grand, child, 2)

	w := f.run()
	events := w.EvaluationInput("demo")
	r := evaluator.Evaluate("demo", events)
	list := r.IdentityFile
	want := []string{"./root-key", "./child-key", "./grand-key", "./tail-key"}
	if !r.Incomplete || !list.Incomplete || len(list.Values) != len(want) ||
		len(list.Declarations) != 9 || len(list.Gaps) != 1 {
		t.Fatalf("accumulation: %+v", r)
	}
	gap := list.Gaps[0]
	for i, v := range list.Values {
		if v.Value != want[i] || v.Provisional != (i == 3) || (v.EventIndex > gap.EventIndex) != (i == 3) {
			t.Errorf("identity %d: %+v, gap=%+v", i, v, gap)
		}
	}
	wantChain := []config.Location{originFor(root, 3), originFor(child, 2)}
	for _, d := range []evaluator.Evidence{list.Values[2].Evidence, list.Declarations[5].Evidence} {
		if d.Record.Location != originFor(grand, 2) || !reflect.DeepEqual(d.Source.IncludeChain, wantChain) {
			t.Fatalf("repeated grandchild identity provenance: %+v", d)
		}
	}
	if list.Declarations[2].EventIndex >= gap.EventIndex || list.Declarations[5].EventIndex <= gap.EventIndex {
		t.Fatalf("repeated occurrence did not straddle the gap: %+v", list)
	}
	p := r.Proxy
	if p.Selected == nil || p.Selected.Value != "relay" || p.Selected.Unresolved || p.Selected.Provisional ||
		p.Uncertain || len(p.Declarations) != 3 || p.Selected.Record.Location != originFor(grand, 1) ||
		!reflect.DeepEqual(p.Selected.Source.IncludeChain, wantChain) ||
		p.Declarations[2].Record.Raw != "ProxyCommand example-command %h" {
		t.Fatalf("proxy precedence and provenance: %+v", p)
	}
	if !reflect.DeepEqual(r, evaluator.Evaluate("demo", w.EvaluationInput("demo"))) {
		t.Fatal("evaluation was nondeterministic")
	}
}

func TestTraversalEvaluationWildcard(t *testing.T) {
	t.Run("partial", func(t *testing.T) {
		f := newSuppliedWalk(t, "Include first branches/*/*.conf\nPort 22\nProxyCommand none\n")
		root := f.req.Path
		first := f.file(t, "first", "User first\nIdentityFile ./first-key\n")
		usable := f.file(t, "branches/z-visible/site.conf", "HostName visible\nIdentityFile ./visible-key\nProxyJump relay\n")
		f.file(t, "branches/a-unconsented/site.conf", "HostName inaccessible\n")
		f.approve(t, first, root, 1)
		dir := filepath.Dir(usable)
		f.grants[filepath.Dir(dir)] = grantDirectory(t, f.d.session, filepath.Dir(dir))
		grant := grantDirectory(t, f.d.session, dir)
		f.grants[dir] = grant
		approveOne(t, f.d.session, f.review(t, usable, root, 1, grant))
		w := f.run()
		r := evaluator.Evaluate("demo", w.EvaluationInput("demo"))
		evaluatedValue(t, r, "user", "first", false)
		evaluatedValue(t, r, "hostname", "visible", true)
		evaluatedValue(t, r, "port", "22", true)
		if !r.Incomplete || len(w.Occurrences) != 3 || !w.Includes[1].Incomplete {
			t.Fatalf("partial expansion: %+v", w)
		}
		list, proxy := r.IdentityFile, r.Proxy
		if !list.Incomplete || len(list.Values) != 2 || list.Values[0].Provisional ||
			!list.Values[1].Provisional || len(list.Gaps) != 1 ||
			list.Gaps[0].EventIndex >= list.Values[1].EventIndex || !proxy.Uncertain ||
			proxy.Selected == nil || !proxy.Selected.Provisional || proxy.Selected.Value != "relay" || proxy.Disabled {
			t.Fatalf("partial expansion effect: %+v", r)
		}
	})
	t.Run("discarded and caller stopped", func(t *testing.T) {
		f := newSuppliedWalk(t, "User before\nHost other\nInclude extras/*.conf\nHost demo\nPort 22\n")
		candidate := f.file(t, "extras/a.conf", "HostName discarded\n")
		dir := filepath.Dir(candidate)
		grant := grantDirectory(t, f.d.session, dir)
		f.grants[dir] = grant
		approveOne(t, f.d.session, f.review(t, candidate, f.req.Path, 3, grant))
		f.d.budget.used[DiscoveryEntries] = MaxDiscoveryEntries
		w := f.run()
		events := w.EvaluationInput("demo")
		r := evaluator.Evaluate("demo", events)
		evaluatedValue(t, r, "user", "before", false)
		if !r.Incomplete || !r.Uncertain["port"] || len(r.Values) != 1 || len(w.Occurrences) != 1 ||
			len(w.Includes[0].Candidates) != 0 || !walkHas(w, "include_discovery_limit") {
			t.Fatalf("discarded expansion and unread caller: %+v %+v", w, r)
		}
		tail := events[len(events)-1]
		if !tail.Missing || tail.Record.Location != originFor(f.req.Path, 4) || tail.Scope.Kind != config.GlobalScope {
			t.Fatalf("unread caller location or scope: %+v", tail)
		}
	})
}

func TestTraversalEvaluationSourceLimits(t *testing.T) {
	for _, classified := range []bool{false, true} {
		name := "supplied"
		if classified {
			name = "classified"
		}
		t.Run(name, func(t *testing.T) {
			run := func(f *suppliedWalk) WalkResult {
				if classified {
					writeFixture(t, f.req.Path, f.text[config.SourceID(f.req.Path)])
					return f.d.walkClassified(f.root, f.req, nil, nil)
				}
				return f.run()
			}
			t.Run("before any records", func(t *testing.T) {
				f := newSuppliedWalk(t, "User omitted\n")
				f.d.budget.directives = config.MaxRecords
				w := run(f)
				r := evaluator.Evaluate("demo", w.EvaluationInput("demo"))
				if !r.Incomplete || !r.Uncertain["user"] || len(r.Values) != 0 || !walkHas(w, string(BudgetExhausted)) {
					t.Fatalf("exhausted root: %+v %+v", w, r)
				}
			})
			t.Run("after a value", func(t *testing.T) {
				f := newSuppliedWalk(t, "User first\nIdentityFile ./first-key\nProxyJump none\nPort 22\n")
				f.d.budget.directives = config.MaxRecords - 3
				w := run(f)
				r := evaluator.Evaluate("demo", w.EvaluationInput("demo"))
				evaluatedValue(t, r, "user", "first", false)
				if !r.Incomplete || !r.Uncertain["port"] || len(r.Values) != 1 || !walkHas(w, "directive_limit") {
					t.Fatalf("truncated root: %+v %+v", w, r)
				}
				list, proxy := r.IdentityFile, r.Proxy
				if !list.Incomplete || len(list.Values) != 1 || list.Values[0].Provisional ||
					len(list.Gaps) != 1 || list.Gaps[0].Record.Location != originFor(f.req.Path, 4) ||
					proxy.Selected == nil || !proxy.Disabled || proxy.Uncertain {
					t.Fatalf("truncated root identity and proxy: %+v", r)
				}
			})
			t.Run("oversized line after a value", func(t *testing.T) {
				f := newSuppliedWalk(t, "User first\n"+strings.Repeat("#", config.MaxLineBytes+1)+"\nPort 22\n")
				w := run(f)
				r := evaluator.Evaluate("demo", w.EvaluationInput("demo"))
				evaluatedValue(t, r, "user", "first", false)
				if !r.Incomplete || !r.Uncertain["port"] || len(r.Values) != 1 || !walkHas(w, "line_too_large") {
					t.Fatalf("oversized line: diagnostics=%+v result=%+v", w.Diagnostics, r)
				}
			})
		})
	}
}
