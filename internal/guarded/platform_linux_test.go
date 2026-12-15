package guarded

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func symlinkUnavailable(error) bool { return false }

func TestForbiddenLinuxObjects(t *testing.T) {
	path := newFixture(t)
	dir := filepath.Dir(path)
	if ValidPath(dir + "/../config") {
		t.Fatal("accepted parent traversal")
	}
	rejectApproval(t, dir+"/../config")

	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	rejectApproval(t, fifo)
	socket := filepath.Join(dir, "socket")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	rejectApproval(t, socket)
	rejectApproval(t, dir)
}

func TestLinuxMountBoundary(t *testing.T) {
	dir, err := os.MkdirTemp("/dev/shm", "ssh-explorer-synthetic-")
	if err != nil {
		t.Skipf("no writable tmpfs fixture mount: %v", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "config")
	writeFixture(t, path, "Host mount.example\n")
	if a, err := pinFile(path); !errors.Is(err, unix.EXDEV) {
		if a != nil {
			_ = a.Close()
		}
		t.Fatalf("expected mount crossing rejection, got %v", err)
	}
}

func TestLinuxReopenPinnedObject(t *testing.T) {
	path := newFixture(t)
	p, err := openParent(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	pin, id, err := p.openFile("config", false, identity{})
	if err != nil {
		t.Fatal(err)
	}
	defer pin.close()
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, "Host replacement.example\n")
	reader, err := openLinuxReader(pin)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.close()
	got, err := reader.snapshot()
	if err != nil || got.id != id {
		t.Fatalf("unexpected descriptor identity: %v", err)
	}
	b := make([]byte, 22)
	n, err := reader.Read(b)
	if err != nil || string(b[:n]) != "Host synthetic.example" {
		t.Fatalf("unexpected descriptor bytes %q: %v", b[:n], err)
	}
}

func TestDiscoveryReleasesLinuxHandles(t *testing.T) {
	d, _, _, root, ssh := discoveryFixture(t)
	ticket := grantDirectory(t, d.session, ssh)
	grants := map[string]Review{ssh: ticket}
	writeFixture(t, filepath.Join(ssh, "one.conf"), "Host synthetic\n")
	descriptors := func() int {
		t.Helper()
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	before := descriptors()
	for i := 0; i < 32; i++ {
		got := d.Discover("*.conf", originFor(root.Path, 1), grants)
		if got.Incomplete || len(got.Candidates) != 1 {
			t.Fatalf("round %d: %+v", i, got)
		}
	}
	if after := descriptors(); after != before {
		t.Fatalf("open descriptor count changed from %d to %d", before, after)
	}
}

func rejectDirectorySubstitution(t *testing.T, s *Session, dir, file Review, req FileRequest) {
	t.Helper()
	directoryFD := dir.entry.dir.handle.fd()
	fileFD := file.entry.file.pin.fd()
	base := filepath.Dir(req.Path)
	if err := os.Rename(base, base+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, req.Path, "Host substitute.example\n")
	a := new(testAccounting)
	b, err := readSynthetic(s, file, req, a, MaxPrefix)
	statusIs(t, err, GuardRejected)
	if b != nil || a.bytes != 0 {
		t.Fatal("replaced directory permitted content access")
	}
	statusIs(t, s.Load(file, req, a), Invalidated)
	assertReleased(t, dir, file)
	for _, fd := range []int{directoryFD, fileFD} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatalf("retired native descriptor %d was still live: %v", fd, err)
		}
	}
}
