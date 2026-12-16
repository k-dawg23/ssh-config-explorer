package guarded

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func symlinkUnavailable(err error) bool {
	return errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

func TestConcurrentSubstitution(t *testing.T) {
	path := newFixture(t)
	a := approvedFixture(t, path)
	original, replacement := path+".original", path+".replacement"
	writeFixture(t, replacement, "Host replacement.example\n")

	// A data handle denies DELETE sharing during the guarded read. A review
	// pin alone permits replacement so that stale consent can be detected.
	a.mu.Lock()
	scope, err := a.verifiedParent(path)
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = scope.close() })
	reader, _, err := scope.openFile(filepath.Base(path), true, a.file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, original); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		_ = reader.close()
		t.Fatalf("rename while data handle is open: expected sharing violation, got %v", err)
	}
	if err := reader.close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, original); err != nil {
		t.Fatalf("rename after data handle closed: %v", err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatalf("install synthetic replacement: %v", err)
	}
	rejectRead(t, a, path)

	// Establish that the replacement exists and is readable after new review.
	fresh := approvedFixture(t, path)
	data, err := fresh.readPrefix(path, MaxPrefix)
	if err != nil || string(data) != "Host replacement.example\n" {
		t.Fatalf("fresh approval did not read replacement: %q, %v", data, err)
	}
}

func rejectDirectorySubstitution(t *testing.T, s *Session, dir, file Review, req FileRequest) {
	t.Helper()
	base := filepath.Dir(req.Path)
	renamed := base + ".original"
	if err := os.Rename(base, renamed); err == nil {
		t.Fatal("retained directory handle permitted directory replacement")
	}
	if err := s.Revoke(dir, Invalidated); err != nil {
		t.Fatal(err)
	}
	assertReleased(t, dir, file)
	statusIs(t, s.Load(file, req, new(testAccounting)), Invalidated)
	if err := os.Rename(base, renamed); err != nil {
		t.Fatalf("directory remained pinned after revocation: %v", err)
	}
}

func TestWindowsSessionReusesVerifiedCaseAlias(t *testing.T) {
	s, root, req := newSession(t)
	approveOne(t, s, root)
	file := includeFixture(t, filepath.Dir(req.Path), "mixed.conf")
	review := prepareInclude(t, s, file)
	if err := s.ApproveFile(review); err != nil {
		t.Fatal(err)
	}
	file.Path = filepath.Join(filepath.Dir(file.Path), "MIXED.CONF")
	if prepareInclude(t, s, file) != review {
		t.Fatal("same native file and context received a duplicate approval")
	}
	statusIs(t, s.Load(review, file, new(testAccounting)), ClassificationUnavailable)
}

func TestWindowsPathPolicy(t *testing.T) {
	for _, path := range []string{
		`C:config`, `\config`, `\\example.invalid\share\config`, `\\?\C:\config`,
		`\\.\C:\config`, `C:\data\NUL.txt`, `C:\data\COM¹.conf`, `C:\data\CONIN$`,
		`C:\data\config:stream`, `C:\data.\config`, `C:\data \config`, `C:\data\..\config`,
	} {
		if ValidPath(path) {
			t.Errorf("accepted invalid path %q", path)
		}
		rejectApproval(t, path)
	}
	for _, overlong := range []string{
		`C:\synthetic\` + strings.Repeat("a", 256),
		`C:\synthetic\` + strings.Repeat("😀", 128),
		`C:\synthetic\` + strings.Repeat("a", 32768),
	} {
		if ValidPath(overlong) {
			t.Fatal("accepted overlong UTF-16 component")
		}
		rejectApproval(t, overlong)
	}
	if _, err := ntOpen(0, strings.Repeat("a", 32768), false, 0); !errors.Is(err, ErrDenied) {
		t.Fatal("native name length guard did not reject oversized input")
	}
	if !ValidPath(`C:/synthetic dir/config`) || !ValidPath(`c:\synthetic dir\config`) {
		t.Fatal("rejected supported absolute path spelling")
	}
}

func TestWindowsCaseAlias(t *testing.T) {
	path := newFixture(t)
	a := approvedFixture(t, path)
	alias := filepath.Join(filepath.Dir(path), "CONFIG")
	data, err := a.readPrefix(alias, MaxPrefix)
	if err != nil || string(data) != "Host synthetic.example\n" {
		t.Fatalf("case alias failed: %v", err)
	}
}

func TestWindowsJunction(t *testing.T) {
	path := newFixture(t)
	external := newFixture(t)
	alias := filepath.Join(filepath.Dir(path), "junction")
	out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", alias, filepath.Dir(external)).CombinedOutput()
	if err != nil {
		t.Fatalf("could not create synthetic junction: %v (%s)", err, out)
	}
	rejectApproval(t, filepath.Join(alias, "config"))
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsSubstVolume(t *testing.T) {
	path := newFixture(t)
	for _, letter := range "ZYXWVUTSRQPONMLKJIHGFED" {
		drive := string(letter) + ":"
		if windows.GetDriveType(windows.StringToUTF16Ptr(drive+`\`)) != windows.DRIVE_NO_ROOT_DIR {
			continue
		}
		if out, err := exec.Command("subst.exe", drive, filepath.Dir(path)).CombinedOutput(); err != nil {
			t.Fatalf("could not create a synthetic drive alias: %v (%s)", err, out)
		}
		t.Cleanup(func() {
			if err := exec.Command("subst.exe", drive, "/D").Run(); err != nil {
				t.Error(err)
			}
		})
		rejectApproval(t, drive+`\config`)
		return
	}
	t.Skip("no unused drive letter for a synthetic drive alias")
}

func TestWindowsACLDenial(t *testing.T) {
	path := newFixture(t)
	a := approvedFixture(t, path)
	u, err := user.Current()
	if err != nil || !strings.HasPrefix(u.Uid, "S-1-") {
		t.Fatalf("could not determine native user SID: %v", err)
	}
	principal := "*" + u.Uid
	out, err := exec.Command("icacls.exe", path, "/deny", principal+":(RD)").CombinedOutput()
	if err != nil {
		t.Fatalf("could not deny READ_DATA on the fixture: %v (%s)", err, out)
	}
	t.Cleanup(func() {
		if err := exec.Command("icacls.exe", path, "/remove:d", principal).Run(); err != nil {
			t.Error(err)
		}
	})
	if _, err := os.ReadFile(path); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("ordinary read did not confirm the synthetic ACL: %v", err)
	}
	data, err := a.readPrefix(path, MaxPrefix)
	if err == nil || len(data) != 0 {
		t.Fatal("read data despite native ACL")
	}
}
