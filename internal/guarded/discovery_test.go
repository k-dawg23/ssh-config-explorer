package guarded

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

type discoveryAccounting struct {
	counts  [4]int
	stop    *Resource
	onEntry func()
}

func (a *discoveryAccounting) Reserve(resource Resource, count int) bool {
	if a.stop != nil && *a.stop == resource {
		return false
	}
	a.counts[resource] += count
	if resource == DiscoveryEntries && a.onEntry != nil {
		a.onEntry()
	}
	return true
}

func originFor(path string, line int) config.Location {
	return config.Location{Source: config.SourceID(path), Line: line}
}

func makeDir(t *testing.T, names ...string) string {
	t.Helper()
	dir := filepath.Join(names...)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func grantDirectory(t *testing.T, s *Session, path string) Review {
	t.Helper()
	ticket, err := s.ReviewDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveDirectory(ticket); err != nil {
		t.Fatal(err)
	}
	return ticket
}

func discoveryFixture(t *testing.T) (*Discovery, *discoveryAccounting, Review, FileRequest, string) {
	t.Helper()
	s, root, req := newSession(t)
	approveOne(t, s, root)
	home := makeDir(t, filepath.Dir(req.Path), "synthetic-profile")
	ssh := makeDir(t, home, ".ssh")
	a := new(discoveryAccounting)
	d := s.NewDiscovery(a)
	d.home = home
	d.homeIssue = ""
	return d, a, root, req, ssh
}

func candidatePaths(result Expansion) []string {
	var paths []string
	for _, c := range result.Candidates {
		paths = append(paths, c.Request.Path)
	}
	return paths
}

func expansionHas(result Expansion, code string) bool {
	return slices.ContainsFunc(result.Diagnostics, func(diag config.Diagnostic) bool { return diag.Code == code })
}

func TestIncludePathInterpretation(t *testing.T) {
	d, a, _, root, ssh := discoveryFixture(t)
	origin := originFor(root.Path, 2)
	for _, tc := range []struct{ argument, want string }{
		{"conf.d/alternate.conf", filepath.Join(ssh, "conf.d", "alternate.conf")},
		{"~/other.conf", filepath.Join(d.home, "other.conf")},
		{filepath.Join(filepath.Dir(root.Path), "external file"), filepath.Join(filepath.Dir(root.Path), "external file")},
	} {
		got := d.Discover(tc.argument, origin, nil)
		if got.Incomplete || !reflect.DeepEqual(candidatePaths(got), []string{tc.want}) ||
			got.Candidates[0].Request.Origin != origin || got.Candidates[0].Request.Directory != (Review{}) {
			t.Fatalf("%q: %+v", tc.argument, got)
		}
	}
	for _, tc := range []struct{ argument, diagnostic string }{
		{"", "invalid_include"},
		{"~someone/conf", "unsupported_include"},
		{"${HOME}/conf", "unsupported_include"},
		{"%d/conf", "unsupported_include"},
		{"a/{b,c}", "unsupported_include"},
		{"a;echo", "unsupported_include"},
		{"a/../b", "unsupported_include"},
		{"a//b", "unsupported_include"},
		{"a/**/b", "invalid_include_pattern"},
		{"a/[broken", "invalid_include_pattern"},
		{"a/[[:alpha:]]", "invalid_include_pattern"},
		{"a/[z-a]", "invalid_include_pattern"},
		{strings.Repeat("a/", MaxPathDepth) + "z", "include_path_limit"},
		{"id_synthetic", "include_resource_excluded"},
	} {
		got := d.Discover(tc.argument, origin, nil)
		if !got.Incomplete || len(got.Candidates) != 0 || !expansionHas(got, tc.diagnostic) {
			t.Fatalf("%q: %+v", tc.argument, got)
		}
	}
	absolute := filepath.VolumeName(root.Path) + "/" + strings.Repeat("a/", MaxPathDepth-1) + "z"
	if got := d.Discover(absolute, origin, nil); got.Incomplete || len(got.Candidates) != 1 {
		t.Fatalf("exact path-depth limit: %+v", got)
	}
	if a.counts != [4]int{5, 0, 0, 0} {
		t.Fatalf("unconsented paths consumed metadata budget: %+v", a)
	}
	d.home = ""
	got := d.Discover("conf", origin, nil)
	if !expansionHas(got, "include_profile_unavailable") {
		t.Fatalf("invalid home: %+v", got)
	}
}

func TestIncludeHomeWithControlledAccount(t *testing.T) {
	d, _, _, root, ssh := discoveryFixture(t)
	origin := originFor(root.Path, 1)
	account := func() (string, error) { return filepath.Dir(ssh), nil }
	variable := "HOME"
	if runtime.GOOS == "windows" {
		variable = "USERPROFILE"
	}
	for _, tc := range []struct {
		configured string
		lookup     func() (string, error)
		want       string
		code       string
	}{
		{d.home, account, d.home, ""},
		{filepath.Dir(root.Path), account, "", "include_profile_mismatch"},
		{"", account, "", "include_profile_unavailable"},
		{d.home, func() (string, error) { return "", errors.New("synthetic lookup failure") }, "", "include_profile_unavailable"},
	} {
		t.Setenv(variable, tc.configured)
		configured, _ := os.UserHomeDir()
		d.home, d.homeIssue = resolveIncludeHome(configured, tc.lookup)
		if d.home != tc.want {
			t.Fatalf("configured %q: unexpected resolved home %q", tc.configured, d.home)
		}
		for _, rel := range []string{"probe.conf", "~/probe.conf"} {
			got := d.Discover(rel, origin, nil)
			if tc.code != "" {
				if len(got.Candidates) != 0 || !got.Incomplete || !expansionHas(got, tc.code) {
					t.Fatalf("configured %q, Include %q: %+v", tc.configured, rel, got)
				}
			} else if got.Incomplete || len(got.Candidates) != 1 {
				t.Fatalf("configured %q, Include %q: %+v", tc.configured, rel, got)
			}
		}
		if got := d.Discover(filepath.Join(filepath.Dir(root.Path), "probe.conf"), origin, nil); got.Incomplete || len(got.Candidates) != 1 {
			t.Fatalf("absolute Include depended on profile: %+v", got)
		}
	}
}

func TestNativeWindowsIncludePaths(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows native paths")
	}
	d, a, _, root, ssh := discoveryFixture(t)
	origin := originFor(root.Path, 1)
	src := config.Parse(config.Lex(config.Source{ID: origin.Source}, []byte(`Include conf.d\one.conf "C:\Synthetic Home\config"`)))
	if src.Uncertain || len(src.Directives) != 1 {
		t.Fatalf("Windows lexing: %+v", src)
	}
	for i, want := range []string{filepath.Join(ssh, "conf.d", "one.conf"), `C:\Synthetic Home\config`} {
		before := a.counts
		got := d.Discover(src.Directives[0].Record.Arguments[i], origin, nil)
		if !reflect.DeepEqual(candidatePaths(got), []string{want}) {
			t.Fatalf("Windows literal: %+v", got)
		}
		before[FileAttempts]++
		if a.counts != before {
			t.Fatalf("Windows literal accounting: got %+v, want %+v", a.counts, before)
		}
	}
	for _, arg := range []string{`C:relative`, `\relative`, `\\server\share\config`, `\\?\C:\config`,
		`x\file:stream`, `x\NUL.txt`, `x\file.`, `x\folder \file`,
		`x\file:*.conf`, `x\file[:].conf`, `x\file"*.conf`, `x\*.conf.`, `x\*.conf `} {
		got := d.Discover(arg, origin, nil)
		if !got.Incomplete || len(got.Candidates) != 0 || !expansionHas(got, "unsupported_include") {
			t.Fatalf("expected unsupported Windows path %q: %+v", arg, got)
		}
	}
	before := a.counts
	if before[FileAttempts] != 2 || before[InputBytes] != 0 {
		t.Fatalf("literal discovery accounting: %+v", a.counts)
	}
	got := d.Discover(`conf.d\*.conf`, origin, nil)
	if !got.Incomplete || len(got.Candidates) != 0 || len(got.Directories) != 0 ||
		!expansionHas(got, "include_glob_semantics_unverified") || a.counts != before || a.counts[InputBytes] != 0 {
		t.Fatalf("Windows wildcard without native case/order evidence: %+v, %+v", got, a)
	}
}

func TestGuardedIncludeDiscovery(t *testing.T) {
	d, a, _, root, ssh := discoveryFixture(t)
	s := d.session
	origin := originFor(root.Path, 4)
	conf := makeDir(t, ssh, "conf.d")
	names := []string{"b.conf", "A.conf", "a.conf", ".hidden.conf", "no-match"}
	lowercase := "a.conf"
	if runtime.GOOS == "windows" {
		// A normal NTFS directory preserves spelling but aliases case variants.
		lowercase = "c.conf"
		names[2] = lowercase
	}
	for _, name := range names {
		writeFixture(t, filepath.Join(conf, name), "Host synthetic\n")
	}
	arg := "conf.d/*.conf"
	got := d.discover(arg, origin, nil, true)
	if !got.Incomplete || !reflect.DeepEqual(got.Directories, []DirectoryRequest{{conf, origin}}) ||
		len(got.Candidates) != 0 || a.counts != [4]int{} {
		t.Fatalf("ungranted directory: %+v, %+v", got, a)
	}
	dir, err := s.ReviewDirectory(conf)
	if err != nil {
		t.Fatal(err)
	}
	grants := map[string]Review{conf: dir}
	got = d.discover(arg, origin, grants, true)
	if !expansionHas(got, "include_pending") || a.counts != [4]int{} {
		t.Fatalf("pending directory: %+v, %+v", got, a)
	}
	if err := s.ApproveDirectory(dir); err != nil {
		t.Fatal(err)
	}
	got = d.discover(arg, origin, grants, true)
	want := []string{filepath.Join(conf, "A.conf"), filepath.Join(conf, lowercase), filepath.Join(conf, "b.conf")}
	slices.Sort(want)
	if got.Incomplete || !reflect.DeepEqual(candidatePaths(got), want) ||
		a.counts != [4]int{3, 0, 1, 5} {
		t.Fatalf("ordering/accounting: %+v, %+v", got, a)
	}
	candidate := got.Candidates[0]
	if candidate.Request.Directory != dir || candidate.Request.Origin != origin {
		t.Fatalf("wrong grant or origin: %+v", candidate)
	}
	file, err := s.ReviewCandidate(candidate)
	if err != nil {
		t.Fatal(err)
	}
	statusIs(t, s.Load(file, candidate.Request, a), Pending)
	approveOne(t, s, file)
	statusIs(t, s.Load(file, candidate.Request, a), ClassificationUnavailable)
	if a.counts[InputBytes] != 0 {
		t.Fatal("production reached content accounting")
	}

	for _, tc := range []struct{ pattern, name string }{
		{"conf.d/[!Ab].conf", lowercase},
		{"conf.d/?.conf", "A.conf"},
		{"conf.d/.*.conf", ".hidden.conf"},
	} {
		exp := d.discover(tc.pattern, origin, grants, true)
		if exp.Incomplete || len(exp.Candidates) == 0 || exp.Candidates[0].Request.Path != filepath.Join(conf, tc.name) {
			t.Fatalf("%s: %+v", tc.pattern, exp)
		}
	}
	empty := d.discover("conf.d/z*.conf", origin, grants, true)
	if empty.Incomplete || !expansionHas(empty, "include_unmatched") || empty.Diagnostics[0].Severity != config.Info {
		t.Fatalf("unmatched: %+v", empty)
	}
	if missing := d.Discover("conf.d/missing.conf", origin, grants); !missing.Incomplete || !expansionHas(missing, "include_missing") {
		t.Fatalf("missing literal: %+v", missing)
	}

	if err := os.Rename(candidate.Request.Path, candidate.Request.Path+".old"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, candidate.Request.Path, "Host replacement\n")
	_, err = s.ReviewCandidate(candidate)
	statusIs(t, err, GuardRejected)
	statusIs(t, s.Load(file, candidate.Request, a), Invalidated)

	if err := s.Revoke(dir, Denied); err != nil {
		t.Fatal(err)
	}
	counted := a.counts
	if denied := d.discover(arg, origin, grants, true); !denied.Incomplete || !expansionHas(denied, "include_denied") || a.counts != counted {
		t.Fatalf("denied grant: %+v, %+v", denied, a)
	}
	assertReleased(t, dir, file)
}

func TestGlobSubdirectoriesAndBlockedEntries(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux wildcard semantics")
	}
	d, _, _, root, ssh := discoveryFixture(t)
	origin := originFor(root.Path, 3)
	aDir := makeDir(t, ssh, "a-site", "nested")
	zDir := makeDir(t, ssh, "z-site", "nested")
	writeFixture(t, filepath.Join(aDir, "one.conf"), "Host a\n")
	writeFixture(t, filepath.Join(zDir, "one.conf"), "Host z\n")
	writeFixture(t, filepath.Join(ssh, "regular-site"), "Host ignored\n")
	grants := map[string]Review{ssh: grantDirectory(t, d.session, ssh)}
	arg := "*-site/nested/*.conf"
	got := d.Discover(arg, origin, grants)
	if !got.Incomplete || !reflect.DeepEqual(got.Directories, []DirectoryRequest{{aDir, origin}, {zDir, origin}}) {
		t.Fatalf("subdirectories: %+v", got)
	}
	grants[aDir] = grantDirectory(t, d.session, aDir)
	grants[zDir] = grantDirectory(t, d.session, zDir)
	got = d.Discover(arg, origin, grants)
	if got.Incomplete || !reflect.DeepEqual(candidatePaths(got), []string{
		filepath.Join(aDir, "one.conf"), filepath.Join(zDir, "one.conf"),
	}) {
		t.Fatalf("nested glob: %+v", got)
	}
	if err := os.Symlink(aDir, filepath.Join(ssh, "link-site")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(aDir, "one.conf"), filepath.Join(aDir, "linked.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(zDir, "one.conf"), filepath.Join(zDir, "hard.conf")); err != nil {
		t.Fatal(err)
	}
	got = d.Discover(arg, origin, grants)
	if !got.Incomplete || !expansionHas(got, "include_entry_unsupported") || !expansionHas(got, "include_guard_rejected") ||
		!reflect.DeepEqual(candidatePaths(got), []string{filepath.Join(aDir, "one.conf")}) {
		t.Fatalf("blocked glob entries: %+v", got)
	}

	// A replaced directory cannot be reused with its old grant.
	if err := os.Rename(aDir, aDir+".old"); err != nil {
		t.Fatal(err)
	}
	makeDir(t, aDir)
	writeFixture(t, filepath.Join(aDir, "replacement.conf"), "Host replacement\n")
	got = d.Discover(arg, origin, grants)
	if !got.Incomplete || !expansionHas(got, "include_guard_rejected") || len(got.Candidates) != 0 {
		t.Fatalf("stale directory: %+v", got)
	}
	assertReleased(t, grants[aDir])
}

func TestDiscoveryDirectoryChangesDuringEnumeration(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux directory substitution during enumeration")
	}
	d, a, _, root, ssh := discoveryFixture(t)
	origin := originFor(root.Path, 4)
	conf := makeDir(t, ssh, "conf.d")
	writeFixture(t, filepath.Join(conf, "first.conf"), "Host synthetic\n")
	ticket := grantDirectory(t, d.session, conf)
	grants := map[string]Review{conf: ticket}
	a.onEntry = func() {
		a.onEntry = nil
		if err := os.Rename(conf, conf+".old"); err != nil {
			t.Fatal(err)
		}
		makeDir(t, conf)
		writeFixture(t, filepath.Join(conf, "replacement.conf"), "Host replacement\n")
	}
	got := d.Discover("conf.d/*.conf", origin, grants)
	if !got.Incomplete || len(got.Candidates) != 0 || !expansionHas(got, "include_guard_rejected") {
		t.Fatalf("directory changed during discovery: %+v", got)
	}
	assertReleased(t, ticket)
}

func TestIncludeDiscoveryLimits(t *testing.T) {
	t.Run("matches", func(t *testing.T) {
		d, a, _, root, ssh := discoveryFixture(t)
		origin := originFor(root.Path, 1)
		grants := map[string]Review{ssh: grantDirectory(t, d.session, ssh)}
		for i := 0; i < MaxIncludeMatches; i++ {
			writeFixture(t, filepath.Join(ssh, fmt.Sprintf("file-%03d", i)), "")
		}
		atLimit := d.discover("file-*", origin, grants, true)
		if atLimit.Incomplete || len(atLimit.Candidates) != MaxIncludeMatches {
			t.Fatalf("exact match limit: %d, %+v", len(atLimit.Candidates), atLimit.Diagnostics)
		}
		writeFixture(t, filepath.Join(ssh, "file-overflow"), "")
		got := d.discover("file-*", origin, grants, true)
		if !expansionHas(got, "include_match_limit") || got.stopped || len(got.Candidates) != 0 ||
			a.counts[DiscoveryEntries] != 2*MaxIncludeMatches+1 {
			t.Fatalf("match limit: %+v, %+v", got, a)
		}
	})
	t.Run("entries across arguments", func(t *testing.T) {
		d, a, _, root, ssh := discoveryFixture(t)
		origin := originFor(root.Path, 1)
		grants := map[string]Review{ssh: grantDirectory(t, d.session, ssh)}
		for i := 0; i < 64; i++ {
			writeFixture(t, filepath.Join(ssh, fmt.Sprintf("counted-%02d", i)), "")
		}
		for i := 0; i < MaxDiscoveryEntries/64; i++ {
			got := d.discover("unmatched-*", origin, grants, true)
			if got.Incomplete {
				t.Fatalf("premature exhaustion on round %d: %+v", i, got)
			}
		}
		got := d.discover("counted-*", origin, grants, true)
		if !got.stopped || !expansionHas(got, "include_discovery_limit") || len(got.Candidates) != 0 ||
			a.counts[DiscoveryEntries] != MaxDiscoveryEntries {
			t.Fatalf("entry limit: %+v, %+v", got, a)
		}
	})
	t.Run("directories across arguments", func(t *testing.T) {
		d, a, _, root, ssh := discoveryFixture(t)
		origin := originFor(root.Path, 1)
		grants := map[string]Review{ssh: grantDirectory(t, d.session, ssh)}
		for i := 0; i < MaxDiscoveryDirectories; i++ {
			if got := d.discover("unmatched-*", origin, grants, true); got.Incomplete {
				t.Fatalf("premature exhaustion on round %d: %+v", i, got)
			}
		}
		got := d.discover("unmatched-*", origin, grants, true)
		if !got.stopped || a.counts[DiscoveryDirectories] != MaxDiscoveryDirectories {
			t.Fatalf("directory limit: %+v, %+v", got, a)
		}
	})
	t.Run("shared accounting refusal", func(t *testing.T) {
		d, a, _, root, ssh := discoveryFixture(t)
		stop := DiscoveryEntries
		a.stop = &stop
		origin := originFor(root.Path, 1)
		grants := map[string]Review{ssh: grantDirectory(t, d.session, ssh)}
		writeFixture(t, filepath.Join(ssh, "entry"), "")
		got := d.discover("*", origin, grants, true)
		if !got.stopped || a.counts[DiscoveryEntries] != 0 || len(got.Candidates) != 0 {
			t.Fatalf("refused entry reservation: %+v, %+v", got, a)
		}
	})
}
