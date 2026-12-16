package guarded

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

type testAccounting struct {
	stop     bool
	attempts int
	bytes    int
}

func (a *testAccounting) Reserve(resource Resource, count int) bool {
	if a.stop {
		return false
	}
	switch resource {
	case FileAttempts:
		a.attempts += count
	case InputBytes:
		a.bytes += count
	default:
		return false
	}
	return true
}

func statusIs(t *testing.T, err error, want Status) {
	t.Helper()
	var outcome *AccessError
	if !errors.As(err, &outcome) || outcome.Status != want {
		t.Fatalf("status = %v, want %s", err, want)
	}
}

func newSession(t *testing.T) (*Session, Review, FileRequest) {
	t.Helper()
	path := newFixture(t)
	s := new(Session)
	// Cleanup is LIFO. Close retained handles before TempDir removes the fixture.
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	root, err := s.SelectRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	return s, root, FileRequest{Path: path}
}

func approveOne(t *testing.T, s *Session, root Review) {
	t.Helper()
	if err := s.ApproveFile(root); err != nil {
		t.Fatal(err)
	}
}

func prepareInclude(t *testing.T, s *Session, req FileRequest) Review {
	t.Helper()
	r, err := s.ReviewFile(req)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func includeFixture(t *testing.T, dir, name string) FileRequest {
	t.Helper()
	path := filepath.Join(dir, name)
	writeFixture(t, path, "Host include.example\n")
	return FileRequest{Path: path, Origin: config.Location{Source: "synthetic-root", Line: 3}}
}

// readSynthetic crosses the production permission and identity checks, then
// uses the foundation's private bounded reader on a disposable fixture.
func readSynthetic(s *Session, ticket Review, req FileRequest, a Accounting, limit int) ([]byte, error) {
	var prefix []byte
	err := s.withApprovedFile(ticket, req, a, func(file *approval, path string) error {
		if limit < 1 || limit > MaxPrefix || !a.Reserve(InputBytes, limit) {
			return &AccessError{Status: BudgetExhausted}
		}
		var err error
		prefix, err = file.readPrefix(path, limit)
		return err
	})
	return prefix, err
}

func TestRootSelectionNeedsContentApproval(t *testing.T) {
	var noRoot Session
	path := newFixture(t)
	statusIs(t, noRoot.Load(Review{}, FileRequest{Path: path}, &testAccounting{}), InvalidRequest)
	if _, err := noRoot.ReviewDirectory(filepath.Dir(path)); err == nil {
		t.Fatal("directory review before selection succeeded")
	}

	s, ticket, req := newSession(t)
	a := new(testAccounting)
	prefix, err := readSynthetic(s, ticket, req, a, MaxPrefix)
	statusIs(t, err, Pending)
	if prefix != nil || a.attempts != 0 || a.bytes != 0 {
		t.Fatal("pending root reached native content access")
	}
	statusIs(t, s.ApproveBatch(ticket), InvalidRequest)
	approveOne(t, s, ticket)

	// Production verifies the approved native identity and stops before any
	// byte reservation. Its API exposes only the incomplete outcome.
	statusIs(t, s.Load(ticket, req, a), ClassificationUnavailable)
	if a.attempts != 1 || a.bytes != 0 {
		t.Fatalf("unexpected production accounting: %+v", a)
	}
	statusIs(t, s.Load(ticket, req, nil), BudgetExhausted)
	prefix, err = readSynthetic(s, ticket, req, a, 4)
	if err != nil || string(prefix) != "Host" || a.bytes != 4 {
		t.Fatalf("synthetic prefix = %q, accounting = %+v, error = %v", prefix, a, err)
	}
	if err := os.WriteFile(req.Path, []byte("Host refreshed.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	prefix, err = readSynthetic(s, ticket, req, a, MaxPrefix)
	if err != nil || string(prefix) != "Host refreshed.example\n" {
		t.Fatalf("same-identity refresh prefix = %q, error = %v", prefix, err)
	}
}

func TestDirectoryConsentAndReviewedBatch(t *testing.T) {
	s, root, req := newSession(t)
	approveOne(t, s, root)
	base := filepath.Dir(req.Path)
	dir, err := s.ReviewDirectory(base)
	if err != nil {
		t.Fatal(err)
	}
	statusIs(t, s.CheckDirectory(dir, base), Pending)
	statusIs(t, s.ApproveFile(dir), InvalidRequest)
	if err := s.ApproveDirectory(dir); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckDirectory(dir, base); err != nil {
		t.Fatal(err)
	}
	a := new(testAccounting)
	first := includeFixture(t, base, "first")
	first.Directory = dir
	individual := prepareInclude(t, s, first)
	b, err := readSynthetic(s, dir, first, a, MaxPrefix)
	statusIs(t, err, InvalidRequest)
	if b != nil {
		t.Fatal("directory ticket returned file contents")
	}
	b, err = readSynthetic(s, individual, first, a, MaxPrefix)
	statusIs(t, err, Pending)
	if b != nil || a.attempts != 0 || a.bytes != 0 {
		t.Fatal("directory approval implied content access")
	}
	if err := s.ApproveFile(individual); err != nil {
		t.Fatal(err)
	}
	if got := prepareInclude(t, s, first); got != individual {
		t.Fatal("unchanged review did not retain its grant")
	}
	b, err = readSynthetic(s, individual, first, a, MaxPrefix)
	if err != nil || string(b) != "Host include.example\n" {
		t.Fatalf("individually approved read = %q, %v", b, err)
	}

	second := includeFixture(t, base, "second")
	third := includeFixture(t, base, "third")
	omitted := includeFixture(t, base, "omitted")
	r2 := prepareInclude(t, s, second)
	r3 := prepareInclude(t, s, third)
	other := prepareInclude(t, s, omitted)
	statusIs(t, s.ApproveBatch(r2, r2), InvalidRequest)
	statusIs(t, s.ApproveBatch(r2, dir), InvalidRequest)
	if r2.entry.status != Pending {
		t.Fatal("failed batch granted a partial approval")
	}
	if err := s.ApproveBatch(r2, r3); err != nil {
		t.Fatal(err)
	}
	if r2.entry.status != BatchApproved || r3.entry.status != BatchApproved {
		t.Fatal("batch decisions were not recorded")
	}
	statusIs(t, s.Load(r2, second, a), ClassificationUnavailable)
	statusIs(t, s.Load(r3, third, a), ClassificationUnavailable)
	statusIs(t, s.Load(other, omitted, a), Pending)
	later := includeFixture(t, base, "later")
	statusIs(t, s.Load(prepareInclude(t, s, later), later, a), Pending)
	if err := s.Revoke(dir, Expired); err != nil {
		t.Fatal(err)
	}
	assertReleased(t, dir, individual)
	statusIs(t, s.Load(individual, first, a), Expired)
	statusIs(t, s.Load(r2, second, a), ClassificationUnavailable)
}

func TestReviewRevocationAndContextChange(t *testing.T) {
	s, root, req := newSession(t)
	approveOne(t, s, root)
	base := filepath.Dir(req.Path)
	a := new(testAccounting)
	for _, reason := range []Status{Denied, Cancelled, Expired, Invalidated} {
		t.Run(string(reason), func(t *testing.T) {
			candidate := includeFixture(t, base, string(reason))
			ticket := prepareInclude(t, s, candidate)
			if reason != Denied {
				approveOne(t, s, ticket)
			}
			if err := s.Revoke(ticket, reason); err != nil {
				t.Fatal(err)
			}
			assertReleased(t, ticket)
			statusIs(t, s.ApproveFile(ticket), reason)
			b, err := readSynthetic(s, ticket, candidate, a, MaxPrefix)
			statusIs(t, err, reason)
			if b != nil {
				t.Fatal("revoked ticket returned contents")
			}
		})
	}

	candidate := includeFixture(t, base, "scope")
	ticket := prepareInclude(t, s, candidate)
	approveOne(t, s, ticket)
	changed := candidate
	changed.Origin.Line++
	statusIs(t, s.Load(ticket, changed, a), Invalidated)
	assertReleased(t, ticket)
	statusIs(t, s.Load(ticket, candidate, a), Invalidated)
	renewed := prepareInclude(t, s, changed)
	statusIs(t, s.Load(renewed, changed, a), Pending)
	if a.attempts != 0 || a.bytes != 0 {
		t.Fatalf("revoked or changed review consumed accounting: %+v", a)
	}
}

func TestChangedFileInvalidatesReviewBeforeBatchGrant(t *testing.T) {
	s, root, req := newSession(t)
	approveOne(t, s, root)
	base := filepath.Dir(req.Path)
	first := includeFixture(t, base, "batch-first")
	second := includeFixture(t, base, "batch-second")
	r1 := prepareInclude(t, s, first)
	r2 := prepareInclude(t, s, second)
	replaceFixture(t, second.Path)
	err := s.ApproveBatch(r1, r2)
	statusIs(t, err, GuardRejected)
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("missing guarded cause: %v", err)
	}
	assertReleased(t, r2)
	a := new(testAccounting)
	statusIs(t, s.Load(r1, first, a), Pending)
	statusIs(t, s.Load(r2, second, a), Invalidated)
	statusIs(t, s.Load(prepareInclude(t, s, second), second, a), Pending)
	if a.attempts != 0 || a.bytes != 0 {
		t.Fatal("failed batch permitted a content attempt")
	}
}

func TestNativeSubstitutionAfterSessionCheck(t *testing.T) {
	s, root, req := newSession(t)
	approveOne(t, s, root)
	a := new(testAccounting)
	err := s.withApprovedFile(root, req, a, func(file *approval, path string) error {
		replaceFixture(t, path)
		if !a.Reserve(InputBytes, MaxPrefix) {
			t.Fatal("test budget refused prefix")
		}
		prefix, err := file.readPrefix(path, MaxPrefix)
		if prefix != nil {
			t.Fatal("substitution exposed data through the loader")
		}
		return err
	})
	statusIs(t, err, GuardRejected)
	if !errors.Is(err, ErrDenied) {
		t.Fatal("loader lost the native rejection")
	}
	statusIs(t, s.Load(root, req, a), Invalidated)
	assertReleased(t, root)
}

func TestChangedDirectoryGrantReleasesDependentFile(t *testing.T) {
	s, root, req := newSession(t)
	approveOne(t, s, root)
	base := filepath.Join(filepath.Dir(req.Path), "discovery")
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := s.ReviewDirectory(base)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveDirectory(dir); err != nil {
		t.Fatal(err)
	}
	candidate := includeFixture(t, base, "include")
	candidate.Directory = dir
	file := prepareInclude(t, s, candidate)
	approveOne(t, s, file)
	rejectDirectorySubstitution(t, s, dir, file, candidate)
}

func TestReplacedRootRevokesDependentIncludes(t *testing.T) {
	s, root, req := newSession(t)
	approveOne(t, s, root)
	include := includeFixture(t, filepath.Dir(req.Path), "dependent")
	file := prepareInclude(t, s, include)
	approveOne(t, s, file)
	replaceFixture(t, req.Path)
	a := new(testAccounting)
	prefix, err := readSynthetic(s, file, include, a, MaxPrefix)
	statusIs(t, err, GuardRejected)
	if prefix != nil || a.bytes != 0 {
		t.Fatal("stale root context allowed a content read")
	}
	assertReleased(t, root, file)
	statusIs(t, s.Load(file, include, a), Invalidated)
}

func TestSessionReplacementCancellationAndClose(t *testing.T) {
	replacement := newFixture(t)
	s, root, req := newSession(t)
	approveOne(t, s, root)
	dir, err := s.ReviewDirectory(filepath.Dir(req.Path))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveDirectory(dir); err != nil {
		t.Fatal(err)
	}
	candidate := includeFixture(t, filepath.Dir(req.Path), "dependent")
	candidate.Directory = dir
	file := prepareInclude(t, s, candidate)
	approveOne(t, s, file)

	other, foreign, otherReq := newSession(t)
	approveOne(t, other, foreign)
	a := new(testAccounting)
	statusIs(t, s.Load(foreign, otherReq, a), Invalidated)
	next, err := s.SelectRoot(replacement)
	if err != nil {
		t.Fatal(err)
	}
	assertReleased(t, root, dir, file)
	statusIs(t, s.Load(file, candidate, a), Invalidated)
	nextReq := FileRequest{Path: replacement}
	statusIs(t, s.Load(next, nextReq, a), Pending)
	approveOne(t, s, next)
	if err := s.Cancel(); err != nil {
		t.Fatal(err)
	}
	assertReleased(t, next)
	statusIs(t, s.Load(next, nextReq, a), Cancelled)
	final, err := s.SelectRoot(replacement)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	assertReleased(t, final)
	statusIs(t, s.Load(final, nextReq, a), Closed)
	_, err = s.SelectRoot(replacement)
	statusIs(t, err, Closed)
}

func TestFailedNativeOpenAndUnusableRootReplacement(t *testing.T) {
	s, root, req := newSession(t)
	approveOne(t, s, root)
	missing := FileRequest{
		Path:   filepath.Join(filepath.Dir(req.Path), "missing"),
		Origin: config.Location{Source: "synthetic-root", Line: 4},
	}
	r, err := s.ReviewFile(missing)
	statusIs(t, err, GuardRejected)
	if errors.Unwrap(err) == nil || r != (Review{}) || len(s.active) != 1 {
		t.Fatalf("failed proposal did not preserve cause and release resources: %v", err)
	}
	_, err = s.SelectRoot(missing.Path)
	statusIs(t, err, GuardRejected)
	assertReleased(t, root)
	if len(s.active) != 0 {
		t.Fatal("failed replacement retained active approvals")
	}
	statusIs(t, s.Load(root, req, new(testAccounting)), Invalidated)
}

func replaceFixture(t *testing.T, path string) {
	t.Helper()
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, "Host replacement.example\n")
}

func assertReleased(t *testing.T, tickets ...Review) {
	t.Helper()
	for _, ticket := range tickets {
		r := ticket.entry
		if r.file != nil || r.dir != nil || r.req != (FileRequest{}) {
			t.Fatal("retired review retained handles or path context")
		}
	}
}
