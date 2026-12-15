package guarded

import (
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

// The fixture supplies separate in-memory text after native authorisation
// succeeds. No parser call or fixture provider is present in production loading.
type suppliedWalk struct {
	d       *Discovery
	root    Review
	req     FileRequest
	ssh     string
	text    map[config.SourceID]string
	files   map[FileRequest]Review
	grants  map[string]Review
	visited []config.SourceID
	t       *testing.T
}

func newSuppliedWalk(t *testing.T, input string) *suppliedWalk {
	t.Helper()
	d, _, root, req, ssh := discoveryFixture(t)
	return &suppliedWalk{d: d, root: root, req: req, ssh: ssh,
		text: map[config.SourceID]string{config.SourceID(req.Path): input}, files: make(map[FileRequest]Review),
		grants: make(map[string]Review), t: t}
}

func (f *suppliedWalk) file(t *testing.T, name, input string) string {
	t.Helper()
	path := filepath.Join(f.ssh, name)
	makeDir(t, filepath.Dir(path))
	writeFixture(t, path, "Host inert-on-disk\n")
	f.text[config.SourceID(path)] = input
	return path
}

func (f *suppliedWalk) review(t *testing.T, path, from string, line int, directory Review) Review {
	t.Helper()
	req := FileRequest{Path: path, Origin: originFor(from, line), Directory: directory}
	ticket := prepareInclude(t, f.d.session, req)
	f.files[req] = ticket
	return ticket
}

func (f *suppliedWalk) approve(t *testing.T, path, from string, line int) {
	t.Helper()
	ticket := f.review(t, path, from, line, Review{})
	approveOne(t, f.d.session, ticket)
}

func (f *suppliedWalk) run() WalkResult {
	return f.d.walk(f.root, f.req, f.grants, f.files, func(source config.Source) config.Configuration {
		f.visited = append(f.visited, source.ID)
		text, ok := f.text[source.ID]
		if !ok {
			f.t.Fatalf("source reached traversal without synthetic text: %q", source.ID)
		}
		return config.Parse(config.Lex(source, []byte(text)))
	})
}

func walkHas(result WalkResult, code string) bool {
	return slices.ContainsFunc(result.Diagnostics, func(diag WalkDiagnostic) bool { return diag.Code == code })
}

func TestSuppliedIncludeTraversal(t *testing.T) {
	f := newSuppliedWalk(t, "User global\nHost outer\nInclude nested/child other\nUser resumed\n"+
		"Match exec 'inert fixture'\nInclude other absent\nPort 42\nHost last\nPort 22\n")
	root := f.req.Path
	child := f.file(t, "nested/child", "User inherited\nInclude grand\nHost inner\nPort 123\n")
	grand := f.file(t, "grand", "User grand\nHost grand-host\nPort 456\n")
	other := f.file(t, "other", "User sibling\n")
	f.approve(t, child, root, 3)
	f.approve(t, grand, child, 2)
	f.approve(t, other, root, 3)
	f.approve(t, other, root, 6)

	got := f.run()
	if !got.Incomplete || !got.Uncertain || !walkHas(got, "include_file_consent") || !walkHas(got, "unsupported_match") {
		t.Fatalf("unresolved conditional state: %+v", got.Diagnostics)
	}
	wantOrder := []string{"User global", "Host outer", "Include nested/child other", "User inherited", "Include grand",
		"User grand", "Host grand-host", "Port 456", "Host inner", "Port 123", "User sibling", "User resumed",
		"Match exec 'inert fixture'", "Include other absent", "User sibling", "Port 42", "Host last", "Port 22"}
	var order []string
	for _, directive := range got.Directives {
		order = append(order, directive.Record.Raw)
	}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("directive order = %v", order)
	}
	if want := []config.Location{originFor(root, 3), originFor(child, 2)}; !reflect.DeepEqual(got.Occurrences[2].Source.IncludeChain, want) {
		t.Fatalf("ancestry = %+v", got.Occurrences)
	}
	if got.Occurrences[2].Parent != 1 || got.Occurrences[3].Parent != 0 || got.Occurrences[4].Parent != 0 ||
		got.Occurrences[3].Source.ID != config.SourceID(other) || got.Occurrences[4].Source.ID != config.SourceID(other) {
		t.Fatalf("occurrences = %+v", got.Occurrences)
	}
	outer := got.Directives[1].Scope
	match := got.Directives[12].Scope
	for _, i := range []int{2, 3, 4, 5, 10, 11} {
		if got.Directives[i].Scope != outer {
			t.Fatalf("%q scope = %d, want %d", order[i], got.Directives[i].Scope, outer)
		}
	}
	if got.Directives[6].Scope == outer || got.Directives[8].Scope == outer ||
		got.Directives[6].Scope == got.Directives[8].Scope || got.Directives[7].Scope != got.Directives[6].Scope {
		t.Fatalf("child/grandchild scope boundaries = %+v", got.Scopes)
	}
	if got.Scopes[match].Kind != config.MatchScope || got.Directives[14].Scope != match || got.Directives[15].Scope != match ||
		got.Occurrences[4].InheritedScope != match || got.Scopes[got.Directives[17].Scope].Kind != config.HostScope {
		t.Fatalf("Match inheritance and structural reset = %+v", got.Scopes)
	}
}

func TestIncludeTraversalCyclesAndDeniedFile(t *testing.T) {
	f := newSuppliedWalk(t, "Include repeat repeat denied\nUser after\n")
	root := f.req.Path
	repeat := f.file(t, "repeat", "User repeated\nInclude \""+filepath.ToSlash(root)+"\"\n")
	denied := f.file(t, "denied", "User inaccessible\n")
	f.approve(t, repeat, root, 1)
	f.approve(t, root, repeat, 2)
	deniedReview := f.review(t, denied, root, 1, Review{})
	if err := f.d.session.Revoke(deniedReview, Denied); err != nil {
		t.Fatal(err)
	}
	got := f.run()
	if !got.Incomplete || !got.Uncertain || !walkHas(got, "include_cycle") || !walkHas(got, string(Denied)) {
		t.Fatalf("cycle/denial: %+v", got.Diagnostics)
	}
	cycles := 0
	for _, diag := range got.Diagnostics {
		if diag.Code == "include_cycle" {
			cycles++
			if diag.Location != originFor(repeat, 2) {
				t.Fatalf("cycle origin: %+v", diag)
			}
		}
	}
	if cycles != 2 || len(got.Occurrences) != 3 || len(got.Directives) != 6 ||
		got.Directives[5].Record.Raw != "User after" ||
		!reflect.DeepEqual(f.visited, []config.SourceID{config.SourceID(root), config.SourceID(repeat), config.SourceID(repeat)}) {
		t.Fatalf("cycle or repetition included wrong sources: %+v", got)
	}
}

func TestIncludeTraversalWithGlobAndBudget(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux wildcard semantics")
	}
	f := newSuppliedWalk(t, "Include extras/z extras/*.conf extras/z\nInclude extras/*.conf\nUser end\n")
	root := f.req.Path
	b := f.file(t, "extras/b.conf", "User b\n")
	a := f.file(t, "extras/a.conf", "User a\n")
	z := f.file(t, "extras/z", "User z\n")
	dir := filepath.Dir(a)
	grant := grantDirectory(t, f.d.session, dir)
	f.grants[dir] = grant
	for _, req := range []struct {
		path string
		line int
	}{{a, 1}, {b, 1}, {z, 1}, {a, 2}, {b, 2}} {
		ticket := f.review(t, req.path, root, req.line, grant)
		approveOne(t, f.d.session, ticket)
	}
	// The first three arguments consume 3 directory operations and 3 entries.
	// The next line cannot finish its expansion after this remaining entry.
	f.d.entries = MaxDiscoveryEntries - 4
	got := f.run()
	if !got.Incomplete || !got.Uncertain || !walkHas(got, "include_discovery_limit") ||
		len(got.Directives) != 6 || got.Directives[5].Record.Raw != "Include extras/*.conf" {
		t.Fatalf("stopped traversal: %+v", got)
	}
	want := []config.SourceID{config.SourceID(root), config.SourceID(z), config.SourceID(a), config.SourceID(b), config.SourceID(z)}
	if !reflect.DeepEqual(f.visited, want) || len(got.Includes) != 4 || len(got.Includes[3].Candidates) != 0 {
		t.Fatalf("order or discarded expansion: %+v, %+v", f.visited, got.Includes)
	}
}

func TestIncludeTraversalDepthAndRecordLimits(t *testing.T) {
	t.Run("depth", func(t *testing.T) {
		f := newSuppliedWalk(t, "Include edge-1\n")
		from := f.req.Path
		for i := 1; i <= config.MaxIncludeDepth+1; i++ {
			child := f.file(t, fmt.Sprintf("edge-%d", i), fmt.Sprintf("Include edge-%d\n", i+1))
			f.approve(t, child, from, 1)
			from = child
		}
		got := f.run()
		if !got.Incomplete || !walkHas(got, "include_depth_limit") || len(got.Occurrences) != config.MaxIncludeDepth+1 ||
			len(got.Occurrences[config.MaxIncludeDepth].Source.IncludeChain) != config.MaxIncludeDepth {
			t.Fatalf("depth limit: %+v, %d occurrences", got.Diagnostics, len(got.Occurrences))
		}
	})
	t.Run("records across occurrences", func(t *testing.T) {
		f := newSuppliedWalk(t, "Include records records\nUser unreachable\n")
		child := f.file(t, "records", strings.Repeat("User synthetic\n", config.MaxRecords/2))
		f.approve(t, child, f.req.Path, 1)
		got := f.run()
		if !got.Incomplete || !walkHas(got, "directive_limit") || len(got.Directives) != config.MaxRecords ||
			got.Directives[len(got.Directives)-1].Occurrence != 2 {
			t.Fatalf("record limit: %+v, %d directives", got.Diagnostics, len(got.Directives))
		}
	})
}

func TestProductionWalkStaysClosed(t *testing.T) {
	f := newSuppliedWalk(t, "Include unclassified\n")
	got := f.d.Walk(f.root, f.req, nil, nil)
	a := f.d.accounting.(*discoveryAccounting)
	if !got.Incomplete || !got.Uncertain || !walkHas(got, string(ClassificationUnavailable)) ||
		len(got.Occurrences) != 0 || len(got.Directives) != 0 || a.counts != [4]int{1, 0, 0, 0} {
		t.Fatalf("production traversal admitted data: %+v, %+v", got, a)
	}
}
