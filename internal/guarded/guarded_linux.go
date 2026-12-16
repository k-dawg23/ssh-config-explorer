package guarded

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Add one so the zero value is closed, including when open returns descriptor 0.
type nativeFile int

func (f nativeFile) fd() int      { return int(f) - 1 }
func (f nativeFile) close() error { return unix.Close(f.fd()) }
func (f nativeFile) Read(b []byte) (int, error) {
	for {
		n, err := unix.Read(f.fd(), b)
		if !errors.Is(err, unix.EINTR) {
			if err == nil && n == 0 {
				return 0, io.EOF
			}
			return n, err
		}
	}
}

// The Linux guard permits neither path aliases through links nor hard links.
func (f nativeFile) resourcePath(path string) (string, error) { return path, nil }

type identity struct {
	device uint64
	inode  uint64
}

type snapshot struct {
	id    identity
	size  int64
	mtime unix.Timespec
	ctime unix.Timespec
}

func (f nativeFile) snapshot() (snapshot, error) {
	var s unix.Stat_t
	if err := unix.Fstat(f.fd(), &s); err != nil {
		return snapshot{}, err
	}
	if s.Mode&unix.S_IFMT != unix.S_IFREG || s.Nlink != 1 {
		return snapshot{}, ErrDenied
	}
	return snapshot{identity{s.Dev, s.Ino}, s.Size, s.Mtim, s.Ctim}, nil
}

func validNativePath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.ContainsRune(path, 0) &&
		validParts(strings.Split(path[1:], "/"))
}

func samePath(a, b string) bool { return a == b }

func accountHome() (string, error) {
	account, err := user.LookupId(strconv.Itoa(unix.Getuid()))
	if err != nil {
		return "", err
	}
	return account.HomeDir, nil
}

const noRedirect = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS |
	unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV

type parent struct {
	handle nativeFile
	id     identity
}

func (p *parent) close() error { return p.handle.close() }

// Linux listings carry no directory observation identity. The granted
// directory itself is still verified by the existing openat2 route.
func (p *parent) hasDirectory(observed directoryObservation) bool {
	return p.id == observed.id
}

func openParent(path string) (*parent, error) {
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open filesystem root: %w", err)
	}
	defer unix.Close(root)
	rel, err := filepath.Rel("/", path)
	if err != nil {
		return nil, ErrDenied
	}
	fd, err := unix.Openat2(root, rel, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: noRedirect,
	})
	if err != nil {
		return nil, fmt.Errorf("open guarded directory: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = unix.Close(fd)
		}
	}()
	var fs unix.Statfs_t
	var dir unix.Stat_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return nil, err
	}
	switch fs.Type {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC:
	default:
		return nil, ErrDenied
	}
	if err := unix.Fstat(fd, &dir); err != nil {
		return nil, err
	}
	keep = true
	return &parent{nativeFile(fd + 1), identity{dir.Dev, dir.Ino}}, nil
}

func (p *parent) openFile(name string, read bool, expected identity) (nativeFile, identity, error) {
	fd, err := unix.Openat2(p.handle.fd(), name, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: noRedirect,
	})
	if err != nil {
		return 0, identity{}, fmt.Errorf("open metadata handle: %w", err)
	}
	file := nativeFile(fd + 1)
	info, err := file.snapshot()
	if err != nil || info.id.device != p.id.device || (read && info.id != expected) {
		_ = file.close()
		return 0, identity{}, ErrDenied
	}
	if !read {
		return file, info.id, nil
	}
	defer file.close()
	reader, err := openLinuxReader(file)
	if err != nil {
		return 0, identity{}, err
	}
	verified, err := reader.snapshot()
	if err != nil || verified != info {
		_ = reader.close()
		return 0, identity{}, ErrDenied
	}
	return reader, info.id, nil
}

// Resolve the kernel's descriptor link over verified procfs while the descriptor
// remains live. The selected filesystem path is never reopened for data access.
func openLinuxReader(file nativeFile) (nativeFile, error) {
	proc, err := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(proc, &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return 0, ErrDenied
	}
	fds, err := unix.Openat2(proc, strconv.Itoa(unix.Getpid())+"/fd", &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: noRedirect,
	})
	if err != nil {
		return 0, err
	}
	defer unix.Close(fds)
	fd, err := unix.Openat(fds, strconv.Itoa(file.fd()), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	return nativeFile(fd + 1), nil
}

// listNames enumerates native directory records through the verified handle.
// Only a fixed-size kernel batch and one parsed name at a time cross this boundary.
func (p *parent) listNames(inspect func(directoryName) bool) (err error) {
	fd, err := unix.Openat2(p.handle.fd(), ".", &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: noRedirect,
	})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()
	before, err := directoryStamp(fd)
	if err != nil {
		return err
	}
	if err := inspectLinuxNames(fd, inspect); err != nil {
		return err
	}
	after, err := directoryStamp(fd)
	if err != nil || after != before {
		return ErrDenied
	}
	return nil
}

func inspectLinuxNames(fd int, inspect func(directoryName) bool) error {
	const lengthOffset = int(unsafe.Offsetof(unix.Dirent{}.Reclen))
	const typeOffset = int(unsafe.Offsetof(unix.Dirent{}.Type))
	const nameOffset = int(unsafe.Offsetof(unix.Dirent{}.Name))
	var buf [8192]byte
	for {
		n, err := unix.ReadDirent(fd, buf[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 {
			return err
		}
		for records := buf[:n]; len(records) != 0; {
			if len(records) <= nameOffset {
				return ErrDenied
			}
			length := int(binary.NativeEndian.Uint16(records[lengthOffset:]))
			if length <= nameOffset || length > len(records) {
				return ErrDenied
			}
			_, _, names := unix.ParseDirent(records[:length], 1, nil)
			if len(names) != 0 {
				kind := otherEntry
				switch records[typeOffset] {
				case unix.DT_DIR:
					kind = directoryEntry
				case unix.DT_LNK, unix.DT_UNKNOWN:
					kind = unresolvedEntry
				}
				if !inspect(directoryName{name: names[0], kind: kind}) {
					return nil
				}
			}
			records = records[length:]
		}
	}
}

func directoryStamp(fd int) ([2]unix.Timespec, error) {
	var stat unix.Stat_t
	err := unix.Fstat(fd, &stat)
	return [2]unix.Timespec{stat.Mtim, stat.Ctim}, err
}
