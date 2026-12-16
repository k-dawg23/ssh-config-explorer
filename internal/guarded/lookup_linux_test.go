package guarded

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Only the selected directory's attributes are simulated. Other queries and
// all opens use the real filesystem. These cases do not prove casefold on disk.
func simulateLinuxLookupFlags(t *testing.T, path string, query func() (uint32, error)) {
	t.Helper()
	var target, root unix.Stat_t
	var filesystem unix.Statfs_t
	if err := unix.Stat(path, &target); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat("/", &root); err != nil {
		t.Fatal(err)
	}
	if err := unix.Statfs("/", &filesystem); err != nil {
		t.Fatal(err)
	}
	if target.Dev != root.Dev || (filesystem.Type != unix.EXT4_SUPER_MAGIC && filesystem.Type != unix.TMPFS_MAGIC) {
		t.Skip("the simulation needs an inode-flags filesystem reachable from root")
	}
	native := readLinuxInodeFlags
	readLinuxInodeFlags = func(fd int) (uint32, error) {
		var opened unix.Stat_t
		if err := unix.Fstat(fd, &opened); err != nil {
			return 0, err
		}
		if opened.Dev == target.Dev && opened.Ino == target.Ino {
			return query()
		}
		return native(fd)
	}
	t.Cleanup(func() { readLinuxInodeFlags = native })
}

func TestLinuxLookupRejectsUnverifiedRoot(t *testing.T) {
	for _, tc := range []struct {
		name         string
		intermediate bool
		flags        uint32
		queryErr     error
	}{
		{name: "folded parent", flags: linuxCasefoldFlag},
		{name: "folded ancestor", intermediate: true, flags: linuxCasefoldFlag},
		{name: "unsupported attribute", queryErr: unix.ENOTTY},
		{name: "denied attribute", queryErr: unix.EACCES},
		{name: "unwritten flags", flags: ^uint32(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ancestor := makeDir(t, t.TempDir(), "ordinary")
			parent := makeDir(t, ancestor, "nested")
			path := filepath.Join(parent, "refused-candidate.conf")
			writeFixture(t, path, "Host synthetic.example\n")
			directory := parent
			if tc.intermediate {
				directory = ancestor
			}
			calls := 0
			simulateLinuxLookupFlags(t, directory, func() (uint32, error) {
				calls++
				return tc.flags, tc.queryErr
			})
			var s Session
			t.Cleanup(func() { _ = s.Close() })
			_, err := s.SelectRoot(path)
			statusIs(t, err, LookupUnverified)
			if calls != 1 || err.Error() != string(LookupUnverified) {
				t.Fatalf("queries = %d, exposed error = %v", calls, err)
			}
		})
	}
}

func TestLinuxLookupNativeExecuteOnly(t *testing.T) {
	parent := t.TempDir()
	var fs unix.Statfs_t
	if err := unix.Statfs(parent, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC && fs.Type != unix.TMPFS_MAGIC {
		t.Skip("current filesystem does not use per-directory flags")
	}
	path := filepath.Join(parent, "execute-only-candidate.conf")
	writeFixture(t, path, "Host synthetic.example\n")
	if err := os.Chmod(parent, 0100); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0700) })
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the execute-only parent must permit traversal: %v", err)
	}
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err == nil {
		_ = unix.Close(fd)
		t.Skip("native identity has permission to read the execute-only directory")
	}
	if !errors.Is(err, unix.EACCES) {
		t.Fatal(err)
	}
	var s Session
	t.Cleanup(func() { _ = s.Close() })
	_, err = s.SelectRoot(path)
	statusIs(t, err, LookupUnverified)
	if !errors.Is(err, unix.EACCES) {
		t.Fatalf("missing native directory-open denial: %v", err)
	}
}

func TestLinuxLookupIncludeRoutes(t *testing.T) {
	d, a, _, root, ssh := discoveryFixture(t)
	ancestor := makeDir(t, ssh, "parent")
	dir := makeDir(t, ancestor, "nested")
	path := filepath.Join(dir, "refused-include.conf")
	writeFixture(t, path, "Host refused.example\n")
	origin := originFor(root.Path, 2)
	grant := grantDirectory(t, d.session, dir)
	outer := grantDirectory(t, d.session, ssh)
	folded := false
	simulateLinuxLookupFlags(t, ancestor, func() (uint32, error) {
		if folded {
			return linuxCasefoldFlag, nil
		}
		return 0, nil
	})

	grants := map[string]Review{dir: grant, ssh: outer}
	got := d.Discover("par*/nested/*.conf", origin, grants)
	if got.Incomplete || len(got.Candidates) != 1 || got.Candidates[0].Request.Path != path {
		t.Fatalf("ordinary nested wildcard: %+v", got)
	}
	literal := d.Discover(path, origin, nil)
	if literal.Incomplete || len(literal.Candidates) != 1 {
		t.Fatalf("unprobed literal: %+v", literal)
	}
	folded = true
	if _, err := d.session.ReviewCandidate(literal.Candidates[0]); err == nil {
		t.Fatal("folded literal route produced a review")
	} else {
		statusIs(t, err, LookupUnverified)
	}
	entries := a.counts[DiscoveryEntries]
	got = d.Discover("parent/nested/*.conf", origin, grants)
	const code = "include_linux_lookup_unverified"
	if !got.Incomplete || len(got.Candidates) != 0 || len(got.Diagnostics) != 1 ||
		got.Diagnostics[0].Code != code || got.Diagnostics[0].Location != origin ||
		got.Diagnostics[0].Message != lookupUnverifiedMessage || a.counts[DiscoveryEntries] != entries {
		t.Fatalf("folded route reached enumeration or lost its diagnostic: %+v, %+v", got, a)
	}
	if a.counts[InputBytes] != 0 {
		t.Fatal("discovery reserved content bytes")
	}
}

func TestLinuxLookupRecheckedAtApprovalAndAccess(t *testing.T) {
	for _, phase := range []string{"approval", "refresh", "admission"} {
		t.Run(phase, func(t *testing.T) {
			s, ticket, req := newSession(t)
			folded := false
			simulateLinuxLookupFlags(t, filepath.Dir(req.Path), func() (uint32, error) {
				if folded {
					return linuxCasefoldFlag, nil
				}
				return 0, nil
			})
			if phase == "approval" {
				folded = true
				statusIs(t, s.ApproveFile(ticket), LookupUnverified)
				statusIs(t, s.Load(ticket, req, new(testAccounting)), Invalidated)
				return
			}
			approveOne(t, s, ticket)
			d := s.NewDiscovery(new(discoveryAccounting))
			if phase == "refresh" {
				folded = true
				result := d.walkClassified(ticket, req, nil, nil)
				if !result.Incomplete || !walkHas(result, string(LookupUnverified)) || len(result.Occurrences) != 0 ||
					d.budget.used[FileAttempts] != 1 || d.budget.used[InputBytes] != 0 {
					t.Fatalf("folded refresh reached admission: %+v, %+v", result, d.budget)
				}
				return
			}
			var content []byte
			err := s.withApprovedFile(ticket, req, d.accounting, func(file *approval, path string) error {
				folded = true // After session verification and before the classification read.
				var err error
				content, err = file.readClassified(path, false, nil, d.budget)
				return err
			})
			statusIs(t, err, LookupUnverified)
			if content != nil || d.budget.used[InputBytes] != 0 {
				t.Fatal("changed lookup admitted candidate bytes")
			}
			statusIs(t, s.Load(ticket, req, new(testAccounting)), Invalidated)
		})
	}
}

func TestLinuxLookupRejectsSubstitutionDuringTraversal(t *testing.T) {
	base := t.TempDir()
	ancestor := makeDir(t, base, "selected")
	dir := makeDir(t, ancestor, "nested")
	path := filepath.Join(dir, "substitution-candidate.conf")
	writeFixture(t, path, "Host original.example\n")
	replacement := makeDir(t, base, "replacement")
	writeFixture(t, filepath.Join(makeDir(t, replacement, "nested"), filepath.Base(path)), "Host replacement.example\n")
	simulateLinuxLookupFlags(t, dir, func() (uint32, error) {
		if err := os.Rename(ancestor, filepath.Join(base, "moved")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(replacement, ancestor); err != nil {
			t.Fatal(err)
		}
		return 0, nil
	})
	var s Session
	t.Cleanup(func() { _ = s.Close() })
	_, err := s.SelectRoot(path)
	statusIs(t, err, LookupUnverified)
}

func TestLinuxLookupFilesystemEvidence(t *testing.T) {
	if err := verifyLinuxFilesystem(-1, unix.PROC_SUPER_MAGIC); !errors.Is(err, errLookupUnverified) {
		t.Fatalf("unsupported filesystem: %v", err)
	}
	for _, release := range []string{"6.8.0-31-generic", "7.0.0-44-generic", "6.7.1", "7.1.0", "unknown"} {
		want := release == "6.8.0-31-generic" || release == "7.0.0-44-generic"
		if err := verifyBtrfsKernel(release); (err == nil) != want {
			t.Errorf("Btrfs release %s: %v", release, err)
		}
	}
	if unsafe.Sizeof(xfsGeometry{}) != 256 || unsafe.Offsetof(xfsGeometry{}.flags) != 92 {
		t.Fatal("incorrect XFS geometry ABI layout")
	}
	for _, geometry := range []xfsGeometry{{version: 5}, {version: 5, flags: 1 << 12}, {version: 4}, {}} {
		want := geometry.version == 5 && geometry.flags == 0
		if err := geometry.verifyLookup(); (err == nil) != want {
			t.Errorf("XFS geometry %+v: %v", geometry, err)
		}
	}
}

func TestLinuxLookupNativeTmpfsAttributes(t *testing.T) {
	dir, err := os.MkdirTemp("/dev/shm", "ssh-explorer-lookup-")
	if err != nil {
		t.Skipf("no writable tmpfs fixture: %v", err)
	}
	defer os.RemoveAll(dir)
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != unix.TMPFS_MAGIC {
		t.Skip("fixture is not tmpfs")
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	err = verifyLinuxDirectoryFlags(fd)
	if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("tmpfs inode flags unavailable on this kernel: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	// This tests the native ioctl on tmpfs only. The production path guard
	// still refuses to traverse the existing /dev/shm mount boundary.
}

func TestLinuxLookupRecheckedBeforeReaderOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pre-reader-candidate.conf")
	writeFixture(t, path, "Host synthetic.example\n")
	file := approvedFixture(t, path)
	calls := 0
	simulateLinuxLookupFlags(t, filepath.Dir(path), func() (uint32, error) {
		calls++
		if calls == 2 {
			return linuxCasefoldFlag, nil
		}
		return 0, nil
	})
	content, err := file.readPrefix(path, MaxPrefix)
	if !errors.Is(err, errLookupUnverified) || content != nil || calls != 2 {
		t.Fatalf("changed flags after the metadata pin: content length %d, calls %d, error %v",
			len(content), calls, err)
	}
}

func TestLinuxLookupNativeCasefoldFixture(t *testing.T) {
	base := os.Getenv("SSH_EXPLORER_LINUX_CASEFOLD_FIXTURE")
	if base == "" {
		t.Skip("set SSH_EXPLORER_LINUX_CASEFOLD_FIXTURE to the pre-provisioned synthetic ext4 fixture")
	}
	folded := filepath.Join(base, "folded")
	foldedFile := filepath.Join(folded, "config")
	nestedFile := filepath.Join(folded, "plain", "config")
	original, err := os.Stat(foldedFile)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := os.Stat(filepath.Join(folded, "CONFIG"))
	if err != nil || !os.SameFile(original, alias) {
		t.Fatalf("the fixture has no proven native case alias: %v", err)
	}
	fd, err := unix.Open(filepath.Dir(nestedFile), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := verifyLinuxDirectoryFlags(fd); err != nil {
		t.Fatalf("the nested parent must be plain: %v", err)
	}

	control := filepath.Join(base, "ordinary", "config")
	approved := approvedFixture(t, control)
	b, err := approved.readPrefix(control, 4)
	if err != nil || string(b) != "Host" {
		t.Fatalf("native control read failed: %q, %v", b, err)
	}
	var s Session
	t.Cleanup(func() { _ = s.Close() })
	for _, path := range []string{foldedFile, filepath.Join(folded, "CONFIG"), nestedFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		_, err := s.SelectRoot(path)
		statusIs(t, err, LookupUnverified)
	}
}

func TestLinuxExclusionLedgerLeavesReferencesInert(t *testing.T) {
	d, _, root, req, ssh := discoveryFixture(t)
	resourceDir := makeDir(t, ssh, "resource-only")
	resource := filepath.Join(resourceDir, "synthetic-resource")
	writeFixture(t, resource, "Host "+withheld+"\n")
	guardQueries := 0
	simulateLinuxLookupFlags(t, resourceDir, func() (uint32, error) {
		guardQueries++
		return 0, nil
	})
	rootText := fmt.Sprintf("IdentityFile %q\n", resource)
	writeFixture(t, req.Path, rootText)
	got := d.walkClassified(root, req, nil, nil)
	if got.Incomplete || guardQueries != 0 || !d.session.exclusions.blocksReference(resource) {
		t.Fatalf("reference-only route: %d native queries, %+v", guardQueries, got.Diagnostics)
	}

	rootText = "Include resource-only/synthetic-resource\n"
	writeFixture(t, req.Path, rootText)
	start := d.budget.used[InputBytes]
	got = d.walkClassified(root, req, nil, nil)
	if !walkHas(got, "include_resource_excluded") || guardQueries != 0 ||
		d.budget.used[InputBytes]-start != len(rootText) || len(got.Occurrences) != 1 {
		t.Fatalf("known exclusion: %d native queries, %+v", guardQueries, got.Diagnostics)
	}
}
