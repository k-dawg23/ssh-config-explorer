package guarded

import (
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	reOpenFile           = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")
	ntQueryDirectoryFile = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryDirectoryFile")
)

// listNames acquires LIST_DIRECTORY on a separate handle to the already
// verified directory. Review and traversal handles never need that right.
func (p *parent) listNames(inspect func(directoryName) bool) (err error) {
	if err := reOpenFile.Find(); err != nil {
		return err
	}
	if err := ntQueryDirectoryFile.Find(); err != nil {
		return err
	}
	value, _, err := reOpenFile.Call(uintptr(p.chain[len(p.chain)-1]),
		windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if windows.Handle(value) == windows.InvalidHandle {
		return err
	}
	handle := nativeFile(value)
	defer func() { err = errors.Join(err, handle.close()) }()
	before, err := p.directoryStamp(handle)
	if err != nil {
		return err
	}
	if err := queryWindowsNames(handle, p.id.volume, inspect); err != nil {
		return err
	}
	after, err := p.directoryStamp(handle)
	if err != nil || before != after {
		return errors.Join(ErrDenied, err)
	}
	return nil
}

func (p *parent) directoryStamp(handle nativeFile) ([2]int64, error) {
	id, _, err := handle.inspect(true)
	if err != nil || id != p.id {
		return [2]int64{}, errors.Join(ErrDenied, err)
	}
	info, err := handle.basicInfo()
	if err != nil || info.flags&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.flags&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return [2]int64{}, errors.Join(ErrDenied, err)
	}
	return [2]int64{info.write, info.change}, nil
}

func queryWindowsNames(handle nativeFile, volume uint64, inspect func(directoryName) bool) error {
	const fileIdExtdDirectoryInformation = 60 // FILE_INFORMATION_CLASS
	// The record ABI requires 8-byte alignment. Read at most 8 KiB per call.
	var buffer [1024]uint64
	bytes := unsafe.Slice((*byte)(unsafe.Pointer(&buffer[0])), int(unsafe.Sizeof(buffer)))
	for {
		var ioStatus windows.IO_STATUS_BLOCK
		result, _, _ := ntQueryDirectoryFile.Call(uintptr(handle), 0, 0, 0,
			uintptr(unsafe.Pointer(&ioStatus)), uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(len(bytes)), fileIdExtdDirectoryInformation, 0, 0, 0)
		switch status := windows.NTStatus(result); status {
		case windows.STATUS_NO_MORE_FILES:
			return nil
		case windows.STATUS_SUCCESS:
			if ioStatus.Information == 0 || ioStatus.Information > uintptr(len(bytes)) {
				return ErrDenied
			}
		default:
			return status
		}
		more, err := inspectWindowsNames(bytes[:ioStatus.Information], volume, inspect)
		if err != nil || !more {
			return err
		}
	}
}

// inspectWindowsNames parses FILE_ID_EXTD_DIR_INFORMATION records. Each
// record carries the primary name and the same 128-bit ID as FileIdInfo.
func inspectWindowsNames(records []byte, volume uint64, inspect func(directoryName) bool) (bool, error) {
	const attributesOffset, nameLengthOffset, idOffset, nameOffset = 56, 60, 72, 88
	for {
		if len(records) < nameOffset {
			return false, ErrDenied
		}
		next := int(binary.LittleEndian.Uint32(records))
		record := records
		if next != 0 {
			if next < nameOffset || next%8 != 0 || next > len(records)-nameOffset {
				return false, ErrDenied
			}
			record = records[:next]
		}
		length := int(binary.LittleEndian.Uint32(record[nameLengthOffset:]))
		if length <= 0 || length%2 != 0 || length > len(record)-nameOffset {
			return false, ErrDenied
		}
		name := decodeWindowsEntryName(record[nameOffset : nameOffset+length])
		if name != "." && name != ".." {
			entry := directoryName{name: name, id: identity{volume: volume}}
			copy(entry.id.fileID[:], record[idOffset:nameOffset])
			if entry.id.fileID == [16]byte{} {
				entry.name = ""
			}
			attributes := binary.LittleEndian.Uint32(record[attributesOffset:])
			switch {
			case attributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0:
				entry.kind = unresolvedEntry
			case attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
				entry.kind = directoryEntry
			}
			if !inspect(entry) {
				return false, nil
			}
		}
		if next == 0 {
			return true, nil
		}
		records = records[next:]
	}
}

func decodeWindowsEntryName(encoded []byte) string {
	var name [255]uint16
	units := len(encoded) / 2
	if units > len(name) {
		return ""
	}
	for i := range units {
		name[i] = binary.LittleEndian.Uint16(encoded[i*2:])
	}
	// Reject unpaired surrogates instead of resolving the lossy replacement
	// spelling to a possibly different file. U+FFFD itself is a valid name.
	for i := 0; i < units; i++ {
		unit := name[i]
		if unit >= 0xd800 && unit <= 0xdbff && i+1 < units &&
			name[i+1] >= 0xdc00 && name[i+1] <= 0xdfff {
			i++
		} else if unit == 0 || (unit >= 0xd800 && unit <= 0xdfff) {
			return ""
		}
	}
	decoded := string(utf16.Decode(name[:units]))
	if strings.ContainsAny(decoded, `/\`) {
		return ""
	}
	return decoded
}
