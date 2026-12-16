package guarded

import (
	"errors"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const linuxCasefoldFlag = 0x40000000

// The directory is opened only for the authorised metadata operation. The
// relative "." cannot name a different directory or traverse a mount.
func openLinuxDirectoryMetadata(pathFD int) (int, error) {
	return unix.Openat2(pathFD, ".", &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: noRedirect,
	})
}

func withLinuxDirectoryMetadata(pathFD int, query func(int) error) (err error) {
	fd, err := openLinuxDirectoryMetadata(pathFD)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()
	var pinned, opened unix.Stat_t
	if err := unix.Fstat(pathFD, &pinned); err != nil {
		return err
	}
	if err := unix.Fstat(fd, &opened); err != nil {
		return err
	}
	if opened.Dev != pinned.Dev || opened.Ino != pinned.Ino || opened.Mode&unix.S_IFMT != unix.S_IFDIR {
		return ErrDenied
	}
	return query(fd)
}

// The syscall seam lets Linux tests exercise unavailable and folded inode
// attributes while keeping native descriptor and traversal checks in use.
var readLinuxInodeFlags = func(fd int) (uint32, error) {
	// FS_IOC_GETFLAGS encodes sizeof(long) but writes a C int.
	flags := ^uint32(0)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.FS_IOC_GETFLAGS, uintptr(unsafe.Pointer(&flags)))
	if errno != 0 {
		return 0, errno
	}
	return flags, nil
}

func verifyLinuxDirectoryFlags(pathFD int) error {
	return withLinuxDirectoryMetadata(pathFD, func(fd int) error {
		flags, err := readLinuxInodeFlags(fd)
		if err != nil {
			return err
		}
		if flags&linuxCasefoldFlag != 0 {
			return errLookupUnverified
		}
		return nil
	})
}

func verifyLinuxFilesystem(root int, fsType int64) error {
	switch fsType {
	case unix.EXT4_SUPER_MAGIC, unix.TMPFS_MAGIC:
		// Verify the inode flags of each containing directory, including root.
		return nil
	case unix.XFS_SUPER_MAGIC:
		// XFS lookup mode is a filesystem feature. RESOLVE_NO_XDEV ensures
		// the result applies to every directory opened on this route.
		return withLinuxDirectoryMetadata(root, verifyXFSGeometry)
	case unix.BTRFS_SUPER_MAGIC:
		// The supported Linux kernel series use exact byte comparison in
		// btrfs_match_dir_item_name and provide no case-folding mount mode.
		var kernel unix.Utsname
		if err := unix.Uname(&kernel); err != nil {
			return err
		}
		return verifyBtrfsKernel(unix.ByteSliceToString(kernel.Release[:]))
	default:
		return errLookupUnverified
	}
}

func verifyBtrfsKernel(release string) error {
	major, rest, ok := strings.Cut(release, ".")
	minor, _, havePatch := strings.Cut(rest, ".")
	series, err := strconv.Atoi(minor)
	if !ok || !havePatch || err != nil || !((major == "6" && series >= 8 && series <= 19) || (major == "7" && series == 0)) {
		return errLookupUnverified
	}
	return nil
}

func verifyXFSGeometry(fd int) error {
	// Linux amd64 XFS_IOC_FSGEOMETRY, _IOR('X', 126, struct xfs_fsop_geom).
	// The v5 UAPI has version and flags at offsets 88 and 92 (256 bytes total).
	if runtime.GOARCH != "amd64" {
		return errLookupUnverified
	}
	var geometry xfsGeometry
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), 0x8100587e, uintptr(unsafe.Pointer(&geometry)))
	if errno != 0 {
		return errno
	}
	return geometry.verifyLookup()
}

type xfsGeometry struct {
	_       [88]byte
	version uint32
	flags   uint32
	_       [160]byte
}

func (geometry xfsGeometry) verifyLookup() error {
	const dirV2CI = 1 << 12
	if geometry.version != 5 || geometry.flags&dirV2CI != 0 {
		return errLookupUnverified
	}
	return nil
}
