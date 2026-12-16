package guarded

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

func TestExclusionLedgerConsentRounds(t *testing.T) {
	d, accounting, root, req, ssh := discoveryFixture(t)
	s := d.session
	proof := filepath.Join(ssh, "late-fixture")
	branch := filepath.Join(ssh, "branch")
	nested := filepath.Join(ssh, "nested")
	controlDir := makeDir(t, ssh, "control")
	control := filepath.Join(controlDir, "eligible")
	const rootText = "Include late-fixture branch branch control/eligible\n"
	const branchText = "Include nested\n"
	nestedText := fmt.Sprintf("IdentityFile %q\n", filepath.ToSlash(proof))
	const controlText = "User legitimate\n"
	writeFixture(t, req.Path, rootText)
	writeFixture(t, proof, "Host "+withheld+"\n")
	writeFixture(t, branch, branchText)
	writeFixture(t, nested, nestedText)
	writeFixture(t, control, controlText)

	sourceLine := originFor(req.Path, 1)
	proofRequest := FileRequest{Path: proof, Origin: sourceLine}
	proofTicket := prepareInclude(t, s, proofRequest)
	approveOne(t, s, proofTicket)
	branchRequest := FileRequest{Path: branch, Origin: sourceLine}
	branchTicket := prepareInclude(t, s, branchRequest)
	approveOne(t, s, branchTicket)
	files := map[FileRequest]Review{branchRequest: branchTicket}

	first := d.walkClassified(root, req, nil, files)
	if !first.Incomplete || len(first.Occurrences) != 3 || s.exclusions.blocksReference(proof) {
		t.Fatalf("first review round: %+v", first.Diagnostics)
	}
	nestedRequest := FileRequest{Path: nested, Origin: originFor(branch, 1)}
	nestedTicket := prepareInclude(t, s, nestedRequest)
	approveOne(t, s, nestedTicket)
	files[nestedRequest] = nestedTicket
	grant := grantDirectory(t, s, controlDir)
	grants := map[string]Review{controlDir: grant}
	second := d.walkClassified(root, req, grants, files)
	if !second.Incomplete || len(second.Occurrences) != 5 || !s.exclusions.blocksReference(proof) {
		t.Fatalf("second review round: %+v", second.Diagnostics)
	}

	controlExpansion := d.Discover("control/eligible", sourceLine, grants)
	if len(controlExpansion.Candidates) != 1 {
		t.Fatalf("directory discovery: %+v", controlExpansion)
	}
	candidate := controlExpansion.Candidates[0]
	controlTicket, err := s.ReviewCandidate(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveBatch(controlTicket); err != nil {
		t.Fatal(err)
	}
	files[candidate.Request] = controlTicket
	files[proofRequest] = proofTicket
	previousBytes := d.budget.used[InputBytes]
	previousSize := s.exclusions.size
	next := s.NewDiscovery(accounting)
	next.home, next.homeIssue = d.home, d.homeIssue
	third := next.walkClassified(root, req, grants, files)
	if !third.Incomplete || !walkHas(third, "include_resource_excluded") || len(third.Occurrences) != 6 ||
		third.Occurrences[5].Source.ID != config.SourceID(control) ||
		d.budget.used[InputBytes]-previousBytes != len(rootText)+2*(len(branchText)+len(nestedText))+len(controlText) ||
		s.exclusions.size != previousSize || strings.Contains(fmt.Sprintf("%+v", third), withheld) {
		t.Fatalf("third review round: %+v, budget %v, ledger bytes %d", third.Diagnostics, d.budget.used, s.exclusions.size)
	}
	_, err = s.ReviewFile(proofRequest)
	statusIs(t, err, ResourceExcluded)
}

func TestExclusionLedgerRefreshAndRetirement(t *testing.T) {
	d, accounting, root, req, ssh := discoveryFixture(t)
	s := d.session
	oldPath := filepath.Join(ssh, "former")
	newPath := filepath.Join(ssh, "current")
	const oldText = "Host eligible-after-refresh\n"
	writeFixture(t, oldPath, oldText)
	writeFixture(t, newPath, "Host "+withheld+"\n")
	initial := fmt.Sprintf("Include former\nIdentityFile %q\n", filepath.ToSlash(oldPath))
	updated := fmt.Sprintf("Include former current\nIdentityFile %q\n", filepath.ToSlash(newPath))
	writeFixture(t, req.Path, initial)
	files := make(map[FileRequest]Review)
	for _, path := range []string{oldPath, newPath} {
		r := FileRequest{Path: path, Origin: originFor(req.Path, 1)}
		review := prepareInclude(t, s, r)
		approveOne(t, s, review)
		files[r] = review
	}
	first := d.walkClassified(root, req, nil, files)
	if !walkHas(first, "include_resource_excluded") {
		t.Fatalf("initial walk: %+v", first.Diagnostics)
	}

	same := refreshFixture(t, d, accounting)
	result := same.walkClassified(root, req, nil, files)
	if len(result.Occurrences) != 1 || !walkHas(result, "include_resource_excluded") ||
		same.budget.used[InputBytes] != len(initial) || !s.exclusions.blocksReference(oldPath) {
		t.Fatalf("unchanged refresh: %+v", result.Diagnostics)
	}

	writeFixture(t, req.Path, updated)
	change := refreshFixture(t, same, accounting)
	result = change.walkClassified(root, req, nil, files)
	if len(result.Occurrences) != 1 || change.budget.used[InputBytes] != len(updated) ||
		s.exclusions.blocksReference(oldPath) || !s.exclusions.blocksReference(newPath) {
		t.Fatalf("changed refresh: %+v", result.Diagnostics)
	}
	result = change.walkClassified(root, req, nil, files)
	if len(result.Occurrences) != 2 || result.Occurrences[1].Source.ID != config.SourceID(oldPath) ||
		change.budget.used[InputBytes] != 2*len(updated)+len(oldText) ||
		strings.Contains(fmt.Sprintf("%+v", result), withheld) {
		t.Fatalf("after retirement: %+v, budget %v", result.Diagnostics, change.budget.used)
	}
}

func TestExclusionLedgerIncompleteAndSupersededRefresh(t *testing.T) {
	d, accounting, root, req, ssh := discoveryFixture(t)
	s := d.session
	oldPath := filepath.Join(ssh, "old-resource")
	newPath := filepath.Join(ssh, "new-resource")
	stale := filepath.Join(ssh, "stale")
	writeFixture(t, req.Path, fmt.Sprintf("IdentityFile %q\n", filepath.ToSlash(oldPath)))
	writeFixture(t, stale, "User initial\n")
	staleRequest := FileRequest{Path: stale, Origin: originFor(req.Path, 1)}
	staleTicket := prepareInclude(t, s, staleRequest)
	approveOne(t, s, staleTicket)
	if got := d.walkClassified(root, req, nil, nil); got.Incomplete {
		t.Fatalf("initial walk: %+v", got.Diagnostics)
	}

	failed := refreshFixture(t, d, accounting)
	writeFixture(t, req.Path, "-----BEGIN OPENSSH PRIVATE KEY-----\n")
	got := failed.walkClassified(root, req, nil, nil)
	if !walkHas(got, string(ProhibitedContent)) || !s.exclusions.blocksReference(oldPath) {
		t.Fatalf("failed refresh: %+v", got.Diagnostics)
	}

	incomplete := refreshFixture(t, failed, accounting)
	updated := fmt.Sprintf("Include stale\nIdentityFile %q\n", filepath.ToSlash(newPath))
	writeFixture(t, req.Path, updated)
	replaceFixture(t, stale)
	got = incomplete.walkClassified(root, req, nil, map[FileRequest]Review{staleRequest: staleTicket})
	if !got.Incomplete || len(got.Occurrences) != 1 || incomplete.budget.used[InputBytes] != len(updated) ||
		!s.exclusions.blocksReference(oldPath) || !s.exclusions.blocksReference(newPath) {
		t.Fatalf("stale consent refresh: %+v", got.Diagnostics)
	}
	assertReleased(t, staleTicket)

	for _, reason := range []Status{Denied, Cancelled, Expired, Invalidated} {
		fresh := prepareInclude(t, s, staleRequest)
		if err := s.Revoke(fresh, reason); err != nil {
			t.Fatal(err)
		}
		got := incomplete.walkClassified(root, req, nil, map[FileRequest]Review{staleRequest: fresh})
		if !walkHas(got, string(reason)) || !s.exclusions.blocksReference(oldPath) ||
			!s.exclusions.blocksReference(newPath) {
			t.Fatalf("refresh after %s: %+v", reason, got.Diagnostics)
		}
	}

	latest := refreshFixture(t, incomplete, accounting)
	before := incomplete.budget.used[InputBytes]
	got = incomplete.walkClassified(root, req, nil, nil)
	if !walkHas(got, string(Invalidated)) || incomplete.budget.used[InputBytes] != before ||
		latest.budget.used[InputBytes] != 0 || !s.exclusions.blocksReference(oldPath) {
		t.Fatalf("superseded refresh: %+v", got.Diagnostics)
	}
	fresh := prepareInclude(t, s, staleRequest)
	approveOne(t, s, fresh)
	got = latest.walkClassified(root, req, nil, map[FileRequest]Review{staleRequest: fresh})
	if got.Incomplete || len(got.Occurrences) != 2 || s.exclusions.blocksReference(oldPath) ||
		!s.exclusions.blocksReference(newPath) {
		t.Fatalf("successful recovery: %+v", got.Diagnostics)
	}
}

func TestExclusionLedgerRetainsProvedIdentity(t *testing.T) {
	d, accounting, root, req, ssh := discoveryFixture(t)
	s := d.session
	target := filepath.Join(ssh, "native-object")
	reference := filepath.Join(ssh, "prior-alias")
	otherReference := filepath.Join(ssh, "other-prior-alias")
	rootText := fmt.Sprintf("Include native-object\nIdentityFile %q\n", filepath.ToSlash(reference))
	writeFixture(t, req.Path, rootText+fmt.Sprintf("IdentityFile %q\n", filepath.ToSlash(otherReference)))
	writeFixture(t, target, "Host "+withheld+"\n")
	r := FileRequest{Path: target, Origin: originFor(req.Path, 1)}
	ticket := prepareInclude(t, s, r)
	approveOne(t, s, ticket)
	d.walkClassified(root, req, nil, nil)
	// Simulate prior alias proof using a real metadata handle to the object.
	// The reference currently has no matching spelling in the fixture.
	scope, err := openParent(ssh)
	if err != nil {
		t.Fatal(err)
	}
	pin, id, err := scope.openFile(filepath.Base(target), false, identity{})
	if err != nil {
		_ = scope.close()
		t.Fatal(err)
	}
	statusIs(t, s.exclusions.rememberObject(id, []string{reference, otherReference}, &pin), ResourceExcluded)
	if err := scope.close(); err != nil {
		t.Fatal(err)
	}
	if pin != 0 {
		t.Fatal("the metadata pin was not transferred")
	}

	// A new review, directory discovery and previously granted consent must
	// all refuse the object when the name alone no longer establishes a match.
	_, err = s.ReviewFile(r)
	statusIs(t, err, ResourceExcluded)
	grant := grantDirectory(t, s, ssh)
	inventory := d.Discover("native-object", r.Origin, map[string]Review{ssh: grant})
	if !inventory.Incomplete || !expansionHas(inventory, "include_resource_excluded") || len(inventory.Candidates) != 0 {
		t.Fatalf("discovery after lost alias: %+v", inventory)
	}
	writeFixture(t, req.Path, rootText)
	refresh := refreshFixture(t, d, accounting)
	got := refresh.walkClassified(root, req, nil, map[FileRequest]Review{r: ticket})
	if !walkHas(got, string(ResourceExcluded)) || refresh.budget.used[InputBytes] != len(rootText) ||
		strings.Contains(fmt.Sprintf("%+v", got), withheld) {
		t.Fatalf("consent reuse after lost alias: %+v", got.Diagnostics)
	}
	statusIs(t, s.exclusions.checkObject(id), ResourceExcluded)
	if s.exclusions.blocksReference(otherReference) || len(s.exclusions.objects[id].references) != 1 {
		t.Fatal("retiring one declaration retired or widened the surviving proof")
	}

	replaceFixture(t, target)
	start := refresh.budget.used[InputBytes]
	got = refresh.walkClassified(root, req, nil, map[FileRequest]Review{r: ticket})
	if !walkHas(got, string(GuardRejected)) || refresh.budget.used[InputBytes]-start != len(rootText) {
		t.Fatalf("the previous exclusion hid replacement consent: %+v", got.Diagnostics)
	}
	assertReleased(t, ticket)
	statusIs(t, s.exclusions.checkObject(id), ResourceExcluded)
	newTicket := prepareInclude(t, s, r)
	approveOne(t, s, newTicket)
	got = refresh.walkClassified(root, req, nil, map[FileRequest]Review{r: newTicket})
	if got.Incomplete || len(got.Occurrences) != 2 {
		t.Fatalf("new identity with renewed consent: %+v", got.Diagnostics)
	}

	replacement := newFixture(t)
	next, err := s.SelectRoot(replacement)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.exclusions.paths) != 0 || len(s.exclusions.objects) != 0 {
		t.Fatal("replacement root inherited the old ledger")
	}
	assertReleased(t, root, ticket, newTicket, grant)
	approveOne(t, s, next)
	_, err = s.ReviewFile(r)
	if err != nil {
		t.Fatalf("replacement root could not review a previously excluded object: %v", err)
	}
	replacementText := fmt.Sprintf("IdentityFile %q\n", filepath.ToSlash(reference))
	writeFixture(t, replacement, replacementText)
	current := s.NewDiscovery(accounting)
	got = current.walkClassified(next, FileRequest{Path: replacement}, nil, nil)
	if got.Incomplete || !s.exclusions.blocksReference(reference) {
		t.Fatalf("replacement did not build its own ledger: %+v", got.Diagnostics)
	}
	if err := s.Cancel(); err != nil {
		t.Fatal(err)
	}
	if len(s.exclusions.paths) != 0 || len(s.exclusions.objects) != 0 {
		t.Fatal("cancelled session retained the root ledger")
	}
	next, err = s.SelectRoot(replacement)
	if err != nil {
		t.Fatal(err)
	}
	approveOne(t, s, next)
	s.NewDiscovery(accounting).walkClassified(next, FileRequest{Path: replacement}, nil, nil)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if len(s.exclusions.paths) != 0 || len(s.exclusions.objects) != 0 {
		t.Fatal("closed session retained the root ledger")
	}
}

func TestExclusionLedgerBoundsAcrossWalks(t *testing.T) {
	t.Run("repeat directive charges", func(t *testing.T) {
		d, accounting, root, req, _ := discoveryFixture(t)
		source := strings.Repeat("User fixture\n", config.MaxRecords/2+1)
		writeFixture(t, req.Path, source)
		if got := d.walkClassified(root, req, nil, nil); got.Incomplete {
			t.Fatalf("initial walk: %+v", got.Diagnostics)
		}
		next := d.session.NewDiscovery(accounting)
		got := next.walkClassified(root, req, nil, nil)
		if !walkHas(got, "directive_limit") || len(got.Directives) != config.MaxRecords/2-1 ||
			next.budget.used[FileAttempts] != 2 || next.budget.used[InputBytes] != 2*len(source) {
			t.Fatalf("cumulative processing limits: %d directives, %+v, %v", len(got.Directives), got.Diagnostics, next.budget.used)
		}
	})
	t.Run("retention ceiling", func(t *testing.T) {
		d, accounting, root, req, ssh := discoveryFixture(t)
		s := d.session
		oldPath := filepath.Join(ssh, "known")
		s.exclusions.record(oldPath, config.SourceID(req.Path), nil)
		s.exclusions.size = MaxInputBytes - 1
		writeFixture(t, req.Path, fmt.Sprintf("IdentityFile %q\n", filepath.ToSlash(filepath.Join(ssh, "new"))))
		got := d.walkClassified(root, req, nil, nil)
		if !walkHas(got, string(BudgetExhausted)) || len(got.Occurrences) != 0 ||
			!s.exclusions.blocksReference(oldPath) || !s.exclusions.full {
			t.Fatalf("ledger capacity: %+v", got.Diagnostics)
		}
		refresh := refreshFixture(t, d, accounting)
		got = refresh.walkClassified(root, req, nil, nil)
		if !walkHas(got, string(BudgetExhausted)) || refresh.budget.used[InputBytes] != 0 ||
			!s.exclusions.blocksReference(oldPath) {
			t.Fatalf("refresh bypassed ledger capacity: %+v", got.Diagnostics)
		}
	})
}

func TestExclusionLedgerRefreshRetiresRemovedContributors(t *testing.T) {
	d, accounting, root, req, ssh := discoveryFixture(t)
	resource := filepath.Join(ssh, "shared-resource")
	child := filepath.Join(ssh, "declarations")
	reference := fmt.Sprintf("IdentityFile %q\n", filepath.ToSlash(resource))
	writeFixture(t, req.Path, "Include declarations\n"+reference)
	writeFixture(t, child, reference)
	r := FileRequest{Path: child, Origin: originFor(req.Path, 1)}
	ticket := prepareInclude(t, d.session, r)
	approveOne(t, d.session, ticket)
	files := map[FileRequest]Review{r: ticket}
	got := d.walkClassified(root, req, nil, files)
	if got.Incomplete || len(d.session.exclusions.paths[resource]) != 2 {
		t.Fatalf("shared resource provenance: %+v", got.Diagnostics)
	}
	writeFixture(t, req.Path, "Include declarations\n")
	refresh := refreshFixture(t, d, accounting)
	got = refresh.walkClassified(root, req, nil, files)
	if got.Incomplete || len(d.session.exclusions.paths[resource]) != 1 {
		t.Fatalf("one surviving contributor: %+v", got.Diagnostics)
	}
	writeFixture(t, req.Path, "User fixture\n")
	refresh = refreshFixture(t, refresh, accounting)
	got = refresh.walkClassified(root, req, nil, files)
	if got.Incomplete || d.session.exclusions.blocksReference(resource) {
		t.Fatalf("retired Include scope: %+v", got.Diagnostics)
	}
}
