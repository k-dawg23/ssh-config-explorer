package guarded

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const aliasBody = "Host synthetic-excluded-sentinel\n"

func requireWindowsNTFS(t *testing.T, path string) {
	t.Helper()
	drive := filepath.VolumeName(path)
	if fixedWindowsDevice(drive) == "" {
		t.Skip("native alias fixture requires a fixed local drive")
	}
	var filesystem [32]uint16
	root := windows.StringToUTF16Ptr(drive + `\`)
	if err := windows.GetVolumeInformation(root, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))); err != nil ||
		windows.UTF16ToString(filesystem[:]) != "NTFS" {
		t.Skipf("native NTFS fixture unavailable on this drive: %v", err)
	}
}

func actualWindowsShortName(t *testing.T, primary string) string {
	t.Helper()
	requireWindowsNTFS(t, primary)
	var buffer [1024]uint16
	size, err := windows.GetShortPathName(windows.StringToUTF16Ptr(primary), &buffer[0], uint32(len(buffer)))
	if err != nil || size == 0 || size >= uint32(len(buffer)) {
		t.Skipf("native short-name discovery is unavailable for this fixture: %v", err)
	}
	short := filepath.Base(windows.UTF16ToString(buffer[:size]))
	if strings.EqualFold(short, filepath.Base(primary)) {
		t.Skip("native fixture has no generated 8.3 name for this component")
	}
	alias := filepath.Join(filepath.Dir(primary), short)
	original, err := os.Stat(primary)
	if err != nil {
		t.Fatal(err)
	}
	alternate, err := os.Stat(alias)
	if err != nil || !os.SameFile(original, alternate) {
		t.Fatalf("reported DOS name did not identify the fixture object: %v", err)
	}
	t.Logf("fixture primary %q and short name %q identify the same object", filepath.Base(primary), short)
	return short
}

func observeWindowsDataOpens(t *testing.T, directiveOnly ...string) *[]string {
	t.Helper()
	var names []string
	create := createWindowsFile
	createWindowsFile = func(handle *windows.Handle, access uint32, attributes *windows.OBJECT_ATTRIBUTES,
		status *windows.IO_STATUS_BLOCK, size *int64, fileAttributes, share, disposition, options uint32,
		ea uintptr, eaLength uint32) error {
		if options&windows.FILE_NON_DIRECTORY_FILE != 0 {
			name := attributes.ObjectName.String()
			if access&windows.FILE_READ_DATA != 0 {
				names = append(names, name)
			}
			for _, sentinel := range directiveOnly {
				if strings.EqualFold(name, sentinel) {
					t.Errorf("resource directive caused a native file open")
				}
			}
		}
		return create(handle, access, attributes, status, size, fileAttributes, share, disposition, options, ea, eaLength)
	}
	t.Cleanup(func() { createWindowsFile = create })
	return &names
}

func TestWindowsNativeAliasAdmission(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "Synthetic Long Directory")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	primary := filepath.Join(dir, "Synthetic Long Resource")
	writeFixture(t, primary, aliasBody)
	dirShort := actualWindowsShortName(t, dir)
	leafShort := actualWindowsShortName(t, primary)
	shortDir := filepath.Join(base, dirShort)
	shortLeaf := filepath.Join(dir, leafShort)
	allShort := filepath.Join(shortDir, leafShort)

	for _, tc := range []struct {
		label, candidate, reference string
	}{
		{"primary reference and short candidate", allShort, primary},
		{"short reference and primary candidate", primary, allShort},
		{"mixed reference and mixed candidate", shortLeaf, filepath.Join(shortDir, filepath.Base(primary))},
		{"case-insensitive reference", primary, filepath.Join(shortDir, strings.ToLower(leafShort))},
	} {
		t.Run(tc.label, func(t *testing.T) {
			a := approvedFixture(t, tc.candidate)
			if a.evidence.names.alternate != leafShort ||
				a.evidence.route.dirs[len(a.evidence.route.dirs)-1].names.alternate != dirShort {
				t.Fatal("guarded NT metadata disagrees with the independent aliases")
			}
			opens := observeWindowsDataOpens(t)
			exclusions := new(sensitivePaths)
			t.Cleanup(func() { _ = exclusions.clear() })
			exclusions.record(tc.reference, "", nil)
			budget := new(loadBudget)
			content, err := a.readClassified(tc.candidate, true, exclusions, budget)
			statusIs(t, err, ResourceExcluded)
			if content != nil || len(*opens) != 0 || budget.used[InputBytes] != 0 {
				t.Fatalf("excluded candidate accessed as data: %v, %v", *opens, budget.used)
			}
		})
	}

	t.Run("recognised primary through short name", func(t *testing.T) {
		path := filepath.Join(dir, "authorized_keys")
		writeFixture(t, path, aliasBody)
		short := actualWindowsShortName(t, path)
		opens := observeWindowsDataOpens(t)
		s := new(Session)
		defer s.Close()
		_, err := s.SelectRoot(filepath.Join(shortDir, short))
		statusIs(t, err, ResourceExcluded)
		if len(*opens) != 0 {
			t.Fatalf("recognised resource reached a data-capable open: %v", *opens)
		}
	})
}

func TestWindowsNativeAliasVerifiedAbsence(t *testing.T) {
	const content = "Host synthetic-control\n"
	path := filepath.Join(t.TempDir(), "NODOS.CFG")
	requireWindowsNTFS(t, path)
	writeFixture(t, path, content)
	a := approvedFixture(t, path)
	if a.evidence.names.state != alternateAbsent {
		t.Fatalf("native 8.3 primary did not verify absence: %+v", a.evidence.names)
	}
	exclusions := new(sensitivePaths)
	t.Cleanup(func() { _ = exclusions.clear() })
	exclusions.record(filepath.Join(filepath.Dir(path), "OTHER~1"), "", nil)
	opens := observeWindowsDataOpens(t)
	budget := new(loadBudget)
	got, err := a.readClassified(path, true, exclusions, budget)
	if err != nil || string(got) != content || len(*opens) != 1 || budget.used[InputBytes] != len(content) {
		t.Fatalf("positive control: %v, opens %v, budget %v", err, *opens, budget.used)
	}
}

func TestWindowsNativeAliasNestedRepeatedIncludes(t *testing.T) {
	d, _, root, req, ssh := discoveryFixture(t)
	dir := filepath.Join(ssh, "Synthetic Nested Directory")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	primary := filepath.Join(dir, "Synthetic Nested Resource")
	writeFixture(t, primary, aliasBody)
	shortDir := filepath.Join(ssh, actualWindowsShortName(t, dir))
	shortLeaf := filepath.Join(dir, actualWindowsShortName(t, primary))
	mixedRef := filepath.Join(shortDir, filepath.Base(primary))

	branch := filepath.Join(ssh, "branch")
	directiveOnly := filepath.Join(ssh, "Synthetic Directive Only")
	writeFixture(t, directiveOnly, "Host synthetic-directive-only\n")
	rootText := fmt.Sprintf("Include branch\nInclude %q\n", filepath.ToSlash(primary))
	branchText := fmt.Sprintf("IdentityFile %q\nInclude %q\nInclude %q\nProxyCommand %q\n",
		filepath.ToSlash(mixedRef), filepath.ToSlash(shortLeaf), filepath.ToSlash(primary), filepath.ToSlash(directiveOnly))
	writeFixture(t, req.Path, rootText)
	writeFixture(t, branch, branchText)
	files := make(map[FileRequest]Review)
	for _, file := range []FileRequest{
		{Path: branch, Origin: originFor(req.Path, 1)},
		{Path: primary, Origin: originFor(req.Path, 2)},
		{Path: shortLeaf, Origin: originFor(branch, 2)},
		{Path: primary, Origin: originFor(branch, 3)},
	} {
		ticket := prepareInclude(t, d.session, file)
		approveOne(t, d.session, ticket)
		files[file] = ticket
	}

	opens := observeWindowsDataOpens(t, filepath.Base(directiveOnly))
	result := d.walkClassified(root, req, nil, files)
	if !result.Incomplete || !result.Uncertain || len(result.Occurrences) != 2 ||
		len(result.Diagnostics) != 3 || len(*opens) != 2 ||
		d.budget.used[InputBytes] != len(rootText)+len(branchText) ||
		d.budget.used[FileAttempts] != 5 || d.budget.used[DiscoveryEntries] != 0 {
		t.Fatalf("occurrences %v, diagnostics %+v, opens %v, budget %v",
			result.Occurrences, result.Diagnostics, *opens, d.budget.used)
	}
	for i, want := range []FileRequest{
		{Origin: originFor(branch, 2)},
		{Origin: originFor(branch, 3)},
		{Origin: originFor(req.Path, 2)},
	} {
		if got := result.Diagnostics[i]; got.Location != want.Origin || got.Code != string(ResourceExcluded) {
			t.Fatalf("diagnostic lost exclusion provenance: %+v", got)
		}
	}
	if strings.Contains(fmt.Sprintf("%+v", result), "synthetic-excluded-sentinel") {
		t.Fatal("excluded contents appeared in the walk")
	}
}

func TestWindowsNativeAliasCaseSensitiveDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "case-test")
	requireWindowsNTFS(t, dir)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("fsutil.exe", "file", "setCaseSensitiveInfo", dir, "enable").CombinedOutput(); err != nil {
		t.Skipf("per-directory NTFS case-sensitivity is unavailable: %v (%s)", err, out)
	}
	lower, upper := filepath.Join(dir, "case.conf"), filepath.Join(dir, "CASE.CONF")
	writeFixture(t, lower, "Host lower-control\n")
	writeFixture(t, upper, "Host upper-control\n")
	first, firstErr := os.Stat(lower)
	second, secondErr := os.Stat(upper)
	if err := errors.Join(firstErr, secondErr); err != nil {
		t.Fatal(err)
	}
	if os.SameFile(first, second) {
		t.Skip("native Win32 file creation did not provide two distinct case-only entries")
	}

	s, root, rootReq := newSession(t)
	approveOne(t, s, root)
	reqA := FileRequest{Path: lower, Origin: originFor(rootReq.Path, 2)}
	reqB := reqA
	reqB.Path = upper
	a := prepareInclude(t, s, reqA)
	b := prepareInclude(t, s, reqB)
	if a.entry.file == nil || b.entry.file == nil || a.entry.file.file == b.entry.file.file ||
		a == b || a.entry.file.evidence.route.dirs[len(a.entry.file.evidence.route.dirs)-1].mode != windowsCaseSensitive {
		t.Fatal("guard did not obtain two distinct case-only identities in the flagged directory")
	}
	if err := s.ApproveBatch(a, b); err != nil {
		t.Fatal(err)
	}
	opens := observeWindowsDataOpens(t)
	budget := new(loadBudget)
	exclusions := new(sensitivePaths)
	t.Cleanup(func() { _ = exclusions.clear() })
	exclusions.record(upper, "", nil)
	content, err := a.entry.file.readClassified(lower, true, exclusions, budget)
	if !errors.Is(err, errAliasUnverified) || content != nil || len(*opens) != 0 || budget.used[InputBytes] != 0 {
		t.Fatalf("comparison in flagged directory: %v, opens %v, budget %v", err, *opens, budget.used)
	}
	content, err = a.entry.file.readClassified(lower, true, nil, budget)
	if err != nil || string(content) != "Host lower-control\n" || len(*opens) != 1 {
		t.Fatalf("case-sensitive positive control: %v, opens %v", err, *opens)
	}
}

func TestWindowsNativeAliasChangeInvalidatesConsent(t *testing.T) {
	s, root, rootReq := newSession(t)
	approveOne(t, s, root)
	file := includeFixture(t, filepath.Dir(rootReq.Path), "Synthetic Changing Alias")
	short := actualWindowsShortName(t, file.Path)
	ticket := prepareInclude(t, s, file)
	approveOne(t, s, ticket)

	path := windows.StringToUTF16Ptr(file.Path)
	handle, err := windows.CreateFile(path, windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Skipf("DELETE access for a synthetic alternate-name change is unavailable: %v", err)
	}
	setShortName := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetFileShortNameW")
	want := "ALTCHG02"
	if strings.EqualFold(short, want) {
		want = "ALTCHG03"
	}
	if err := setShortName.Find(); err != nil {
		_ = windows.CloseHandle(handle)
		t.Skipf("native short-name setter unavailable: %v", err)
	}
	newName := windows.StringToUTF16Ptr(want)
	result, _, setErr := setShortName.Call(uintptr(handle), uintptr(unsafe.Pointer(newName)))
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
	if result == 0 {
		t.Skipf("setting a short name on the disposable NTFS fixture is unavailable: %v", setErr)
	}
	if got := actualWindowsShortName(t, file.Path); got != want {
		t.Fatalf("short-name change did not take effect: %q", got)
	}

	opens := observeWindowsDataOpens(t)
	budget := new(loadBudget)
	err = s.withApprovedFile(ticket, file, new(testAccounting), func(a *approval, path string) error {
		_, err := a.readClassified(path, true, nil, budget)
		return err
	})
	statusIs(t, err, AliasChanged)
	statusIs(t, s.Load(ticket, file, new(testAccounting)), Invalidated)
	if len(*opens) != 0 || budget.used[InputBytes] != 0 {
		t.Fatalf("stale consent opened data: %v, budget %v", *opens, budget.used)
	}
	fresh := prepareInclude(t, s, file)
	if fresh == ticket {
		t.Fatal("altered metadata reused the old grant")
	}
	statusIs(t, s.Load(fresh, file, new(testAccounting)), Pending)
	approveOne(t, s, fresh)
	statusIs(t, s.Load(fresh, file, new(testAccounting)), ClassificationUnavailable)
}

func TestWindowsNativeAliasDiscoveryCorroboration(t *testing.T) {
	d, _, _, req, ssh := discoveryFixture(t)
	excluded := filepath.Join(ssh, "Synthetic Listed Resource")
	eligible := filepath.Join(ssh, "Synthetic Listed Configuration")
	writeFixture(t, excluded, aliasBody)
	writeFixture(t, eligible, "Host synthetic-listed-control\n")
	short := actualWindowsShortName(t, excluded)
	exclusions := new(sensitivePaths)
	t.Cleanup(func() { _ = exclusions.clear() })
	exclusions.record(filepath.Join(ssh, short), "", nil)
	grants := map[string]Review{ssh: grantDirectory(t, d.session, ssh)}
	origin := originFor(req.Path, 2)
	opens := observeWindowsDataOpens(t)
	got := d.discoverWithExclusions("Synthetic Listed*", origin, grants, true, exclusions)
	if !got.Incomplete || len(got.Diagnostics) != 1 || !expansionHas(got, "include_resource_excluded") ||
		got.Diagnostics[0].Location != origin || len(got.Candidates) != 1 ||
		got.Candidates[0].Request.Path != eligible || len(*opens) != 0 ||
		d.budget.used[DiscoveryDirectories] != 1 || d.budget.used[DiscoveryEntries] != 2 ||
		d.budget.used[FileAttempts] != 2 || d.budget.used[InputBytes] != 0 {
		t.Fatalf("alias-aware discovery: %+v, opens %v, budget %v", got, *opens, d.budget.used)
	}
}
