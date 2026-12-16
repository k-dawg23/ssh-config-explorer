package guarded

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func TestWindowsDirectoryRecords(t *testing.T) {
	record := func(name []uint16, attributes uint32, tag byte) []byte {
		buf := make([]byte, (88+2*len(name)+7)&^7)
		binary.LittleEndian.PutUint32(buf[56:], attributes)
		binary.LittleEndian.PutUint32(buf[60:], uint32(2*len(name)))
		buf[72] = tag
		for i, unit := range name {
			binary.LittleEndian.PutUint16(buf[88+2*i:], unit)
		}
		return buf
	}
	dot := record([]uint16{'.'}, windows.FILE_ATTRIBUTE_DIRECTORY, 0)
	first := record(utf16.Encode([]rune("name-𝄞.conf")), 0, 1)
	last := record([]uint16{0xd800}, windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY, 2)
	binary.LittleEndian.PutUint32(dot, uint32(len(dot)))
	binary.LittleEndian.PutUint32(first, uint32(len(first)))
	batch := append(append(dot, first...), last[:90]...) // The last record needs no padding.
	var entries []directoryName
	more, err := inspectWindowsNames(batch, 7, fileIdExtdDirectoryInformation, func(entry directoryName) bool {
		entries = append(entries, entry)
		return true
	})
	want := []directoryName{
		{name: "name-𝄞.conf", id: identity{7, [16]byte{1}}},
		{kind: unresolvedEntry, id: identity{7, [16]byte{2}}},
	}
	if err != nil || !more || !reflect.DeepEqual(entries, want) {
		t.Fatalf("decoded records: %t, %+v, %v", more, entries, err)
	}
	calls := 0
	more, err = inspectWindowsNames(batch, 7, fileIdExtdDirectoryInformation, func(directoryName) bool { calls++; return false })
	if err != nil || more || calls != 1 {
		t.Fatalf("callback cancellation: %t, %d, %v", more, calls, err)
	}
	misaligned := append([]byte(nil), batch...)
	binary.LittleEndian.PutUint32(misaligned, uint32(len(dot)-1))
	for _, bad := range [][]byte{nil, batch[:88], batch[:len(batch)-1], misaligned} {
		if _, err := inspectWindowsNames(bad, 7, fileIdExtdDirectoryInformation, func(directoryName) bool { return true }); !errors.Is(err, ErrDenied) {
			t.Fatalf("malformed record was accepted: %v", err)
		}
	}
}

func TestWindowsDirectoryEnumeration(t *testing.T) {
	dir := makeDir(t, t.TempDir(), "listing")
	const name = "entry.conf"
	writeFixture(t, filepath.Join(dir, name), "Host synthetic\n")

	t.Run("verified listing and identity rejection", func(t *testing.T) {
		p, err := openParent(dir)
		if err != nil {
			t.Fatalf("open guarded directory chain: %v", err)
		}
		t.Cleanup(func() {
			if err := p.close(); err != nil {
				t.Error(err)
			}
		})
		file, id, err := p.openFile(name, false, identity{})
		if err != nil {
			t.Fatalf("open entry for independent identity comparison: %v", err)
		}
		if err := file.close(); err != nil {
			t.Fatal(err)
		}
		var entries []directoryName
		err = p.listNames(func(entry directoryName) bool {
			entries = append(entries, entry)
			return true
		}, false)
		if err != nil {
			t.Fatalf("guarded listing failed after %d entries: %v", len(entries), err)
		}
		if want := []directoryName{{name: name, id: id}}; !reflect.DeepEqual(entries, want) {
			t.Fatalf("class 60 record did not match the handle-relative entry: got %+v, want %+v", entries, want)
		}
		t.Log("guarded reopen, pre/post identity and change metadata checks, class 60 query and record validation passed")

		p.id.fileID[0] ^= 1
		called := false
		err = p.listNames(func(directoryName) bool { called = true; return false }, false)
		if called || !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "directory identity mismatch") {
			t.Fatalf("expected identity rejection before the first entry, callback=%t, error=%v", called, err)
		}
	})
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("fixture removal after listing and identity rejection: %v", err)
	}
}

func TestWindowsDiscoveryCaseAliasesAndSubstitution(t *testing.T) {
	d, a, _, root, ssh := discoveryFixture(t)
	origin := originFor(root.Path, 1)
	dir := makeDir(t, ssh, "mixed")
	file := filepath.Join(dir, "alpha.conf")
	writeFixture(t, file, "Host synthetic\n")
	ticket := grantDirectory(t, d.session, dir)
	alias := filepath.Join(ssh, "MIXED")
	if again, err := d.session.ReviewDirectory(alias); err != nil || again != ticket {
		t.Fatalf("case alias did not reuse the directory review: %v", err)
	}
	grants := map[string]Review{alias: ticket}
	if got := d.Discover(`MIXED\*.conf`, origin, grants); !expansionHas(got, "include_glob_semantics_unverified") ||
		len(got.Candidates) != 0 || a.counts != [4]int{} {
		t.Fatalf("unverified production glob: %+v", got)
	}
	got := d.discover(`MIXED\*.conf`, origin, grants, true)
	if got.Incomplete || len(got.Candidates) != 1 || got.Candidates[0].id == (identity{}) {
		t.Fatalf("directory alias discovery: %+v", got)
	}
	candidate := got.Candidates[0]
	review, err := d.session.ReviewCandidate(candidate)
	if err != nil {
		t.Fatal(err)
	}
	fileAlias := candidate.Request
	fileAlias.Path = filepath.Join(dir, "ALPHA.CONF")
	if again := prepareInclude(t, d.session, fileAlias); again != review {
		t.Fatal("the same native candidate received a second review")
	}
	statusIs(t, d.session.Load(ticket, candidate.Request, a), InvalidRequest)
	statusIs(t, d.session.Load(review, candidate.Request, a), Pending)
	approveOne(t, d.session, review)
	statusIs(t, d.session.Load(review, candidate.Request, a), ClassificationUnavailable)
	if a.counts[InputBytes] != 0 {
		t.Fatal("metadata discovery spent content bytes")
	}
	if err := os.Rename(file, file+".old"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, file, "Host replacement\n")
	_, err = d.session.ReviewCandidate(candidate)
	statusIs(t, err, GuardRejected)
	statusIs(t, d.session.Load(review, candidate.Request, a), Invalidated)
	// A replacement after listing but before pinning must also fail the ID check.
	p, err := openParent(dir)
	if err != nil {
		t.Fatal(err)
	}
	exp := expansion{discovery: d, origin: origin}
	exp.pinMatch(p, ticket, file, directoryName{id: candidate.id}, true, false)
	if err := p.close(); err != nil {
		t.Fatal(err)
	}
	if len(exp.result.Candidates) != 0 || !expansionHas(exp.result, "include_guard_rejected") {
		t.Fatalf("substitution before candidate pin: %+v", exp.result)
	}
	if err := os.Rename(dir, dir+".old"); err == nil {
		t.Fatal("renamed a directory with an active grant")
	}
	if err := d.session.Revoke(ticket, Cancelled); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatalf("directory handles survived revocation: %v", err)
	}
	makeDir(t, dir)
	if got := d.discover(`MIXED\*.conf`, origin, grants, true); !expansionHas(got, "include_cancelled") || len(got.Candidates) != 0 {
		t.Fatalf("replacement inherited old grant: %+v", got)
	}
}

func TestWindowsDiscoveryJunctionAndNestedGrant(t *testing.T) {
	d, _, _, root, ssh := discoveryFixture(t)
	origin := originFor(root.Path, 1)
	inside := makeDir(t, ssh, "real-site", "nested")
	outside := makeDir(t, filepath.Dir(root.Path), "outside")
	writeFixture(t, filepath.Join(inside, "real.conf"), "Host synthetic\n")
	writeFixture(t, filepath.Join(outside, "outside.conf"), "Host outside\n")
	junction := filepath.Join(ssh, "linked-site")
	if out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", junction, outside).CombinedOutput(); err != nil {
		t.Fatalf("create synthetic junction: %v (%s)", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(junction) })
	fileJunction := filepath.Join(inside, "linked.conf")
	if out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", fileJunction, outside).CombinedOutput(); err != nil {
		t.Fatalf("create synthetic final reparse entry: %v (%s)", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(fileJunction) })
	_, err := d.session.ReviewDirectory(junction)
	statusIs(t, err, GuardRejected)
	grants := map[string]Review{ssh: grantDirectory(t, d.session, ssh)}
	arg := `*-site\nested\*.conf`
	got := d.discover(arg, origin, grants, true)
	if !reflect.DeepEqual(got.Directories, []DirectoryRequest{{inside, origin}}) ||
		len(got.Candidates) != 0 || !expansionHas(got, "include_entry_unsupported") {
		t.Fatalf("nested scope and junction rejection: %+v", got)
	}
	grants[inside] = grantDirectory(t, d.session, inside)
	got = d.discover(arg, origin, grants, true)
	if !reflect.DeepEqual(candidatePaths(got), []string{filepath.Join(inside, "real.conf")}) ||
		!got.Incomplete || !expansionHas(got, "include_guard_rejected") {
		t.Fatalf("verified nested candidate: %+v", got)
	}
	// A granted child beneath a different observed ancestor cannot be used.
	exp := expansion{discovery: d, origin: origin, grants: grants}
	wrong := directoryObservation{path: filepath.Dir(inside), id: got.Candidates[0].id}
	if handle, _ := exp.directory(inside, wrong); handle != nil {
		_ = handle.close()
		t.Fatal("traversed a different listed ancestor")
	}
}

func TestWindowsDiscoveryListRightAndCleanup(t *testing.T) {
	d, a, _, root, ssh := discoveryFixture(t)
	origin := originFor(root.Path, 1)
	dir := makeDir(t, ssh, "limited")
	writeFixture(t, filepath.Join(dir, "file.conf"), "Host synthetic\n")
	grant := grantDirectory(t, d.session, dir)
	grants := map[string]Review{dir: grant}
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	principal := "*" + user.User.Sid.String()
	if out, err := exec.Command("icacls.exe", dir, "/deny", principal+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("deny synthetic LIST_DIRECTORY: %v (%s)", err, out)
	}
	denied := true
	removeDenial := func() {
		t.Helper()
		if out, err := exec.Command("icacls.exe", dir, "/remove:d", principal).CombinedOutput(); err != nil {
			t.Errorf("remove synthetic ACL: %v (%s)", err, out)
		} else {
			denied = false
		}
	}
	t.Cleanup(func() {
		if denied {
			removeDenial()
		}
	})
	if err := d.session.CheckDirectory(grant, dir); err != nil {
		t.Fatalf("directory metadata access now requires LIST_DIRECTORY: %v", err)
	}
	p, err := openParent(dir)
	if err != nil {
		t.Fatalf("open guarded metadata chain under listing ACL denial: %v", err)
	}
	listed := false
	err = p.listNames(func(directoryName) bool { listed = true; return false }, false)
	if closeErr := p.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if listed || !errors.Is(err, windows.STATUS_ACCESS_DENIED) {
		t.Fatalf("listing ACL did not deny the listing handle: callback=%t, error=%v", listed, err)
	}
	t.Logf("expected synthetic listing ACL denial: %v", err)
	for i := range 2 {
		got := d.discover(`limited\*.conf`, origin, grants, true)
		if !expansionHas(got, "include_enumeration_incomplete") || len(got.Candidates) != 0 ||
			a.counts[DiscoveryDirectories] != i+1 || a.counts[DiscoveryEntries] != 0 {
			t.Fatalf("failed directory query: %+v, %+v", got, a)
		}
	}
	removeDenial()
	if denied {
		t.FailNow()
	}
	p, err = openParent(dir)
	if err != nil {
		t.Fatalf("open guarded metadata chain after ACL restoration: %v", err)
	}
	listed = false
	err = p.listNames(func(directoryName) bool { listed = true; return true }, false)
	if closeErr := p.close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil || !listed {
		t.Fatalf("listing after ACL restoration: callback=%t, error=%v", listed, err)
	}
	stop := DiscoveryEntries
	a.stop = &stop
	got := d.discover(`limited\*.conf`, origin, grants, true)
	if !got.stopped || len(got.Candidates) != 0 || !expansionHas(got, "include_discovery_limit") {
		t.Fatalf("enumeration cancellation: %+v", got)
	}
	if err := d.session.Cancel(); err != nil {
		t.Fatal(err)
	}
	assertReleased(t, grant)
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatalf("handles remained after errors and cancellation: %v", err)
	}
	if err := os.RemoveAll(dir + ".old"); err != nil {
		t.Fatalf("remove fixture after errors and cancellation: %v", err)
	}
}

func TestWindowsDirectoryGrantRelease(t *testing.T) {
	for _, tc := range []struct {
		name    string
		release func(*Session, Review) error
	}{
		{"revocation", func(s *Session, grant Review) error { return s.Revoke(grant, Cancelled) }},
		{"cancellation", func(s *Session, _ Review) error { return s.Cancel() }},
		{"session closure", func(s *Session, _ Review) error { return s.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, root, req := newSession(t)
			approveOne(t, s, root)
			dir := makeDir(t, filepath.Dir(req.Path), "held")
			grant := grantDirectory(t, s, dir)
			renamed := dir + ".old"
			if err := os.Rename(dir, renamed); err == nil {
				t.Fatal("renamed a directory with an active grant")
			}
			if err := os.Remove(dir); err == nil {
				t.Fatal("deleted an empty directory with an active grant")
			}
			if err := tc.release(s, grant); err != nil {
				t.Fatal(err)
			}
			assertReleased(t, grant)
			if err := os.Rename(dir, renamed); err != nil {
				t.Fatalf("rename after releasing the grant: %v", err)
			}
			if err := os.Remove(renamed); err != nil {
				t.Fatalf("delete after releasing the grant: %v", err)
			}
		})
	}
}

func TestWindowsProfileSpellingUsesAccountAnchor(t *testing.T) {
	home := filepath.Join(t.TempDir(), "MiXeD")
	t.Setenv("USERPROFILE", strings.ToUpper(home))
	configured, err := os.UserHomeDir()
	if err != nil || configured == home {
		t.Fatalf("Go did not use the controlled environment: %q, %v", configured, err)
	}
	got, code := resolveIncludeHome(configured, func() (string, error) { return home, nil })
	if code != "" || got != home {
		t.Fatalf("resolved anchor %q (%s)", got, code)
	}
}

func TestWindowsDirectoryAliasRecords(t *testing.T) {
	primary := utf16.Encode([]rune("Synthetic Listed Name"))
	dos := utf16.Encode([]rune("SYNTHE~1"))
	record := make([]byte, 114+2*len(primary))
	binary.LittleEndian.PutUint32(record[60:], uint32(2*len(primary)))
	record[72] = 19
	record[88] = byte(2 * len(dos))
	for i, unit := range dos {
		binary.LittleEndian.PutUint16(record[90+2*i:], unit)
	}
	for i, unit := range primary {
		binary.LittleEndian.PutUint16(record[114+2*i:], unit)
	}
	for _, tc := range []struct {
		length byte
		state  alternateState
	}{
		{byte(2 * len(dos)), alternatePresent},
		{0, alternateAbsent},
		{3, alternateUnknown},
		{26, alternateUnknown},
	} {
		record[88] = tc.length
		var entry directoryName
		more, err := inspectWindowsNames(record, 7, fileIdExtdBothDirectoryInformation, func(got directoryName) bool {
			entry = got
			return true
		})
		if err != nil || !more || entry.name != "Synthetic Listed Name" || entry.names.state != tc.state ||
			entry.id != (identity{7, [16]byte{19}}) ||
			(tc.state == alternatePresent && entry.names.alternate != "SYNTHE~1") {
			t.Fatalf("class 63 output for short length %d: %+v, %v", tc.length, entry, err)
		}
	}
}
