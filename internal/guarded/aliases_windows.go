package guarded

import (
	"encoding/binary"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ntQueryInformationFile = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryInformationFile")

const fileAlternateNameInformation = 21

func queryWindowsInfo(file nativeFile, class uint32, buffer []uint32) (windows.NTStatus, []byte) {
	if ntQueryInformationFile.Find() != nil {
		return windows.STATUS_NOT_SUPPORTED, nil
	}
	var ioStatus windows.IO_STATUS_BLOCK
	out := unsafe.Slice((*byte)(unsafe.Pointer(&buffer[0])), len(buffer)*4)
	result, _, _ := ntQueryInformationFile.Call(uintptr(file), uintptr(unsafe.Pointer(&ioStatus)),
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(out)), uintptr(class))
	status := windows.NTStatus(result)
	if status != windows.STATUS_SUCCESS || ioStatus.Information > uintptr(len(out)) {
		return status, nil
	}
	return status, out[:ioStatus.Information]
}

func readWindowsAlternate(file nativeFile) (string, alternateState) {
	var buffer [16]uint32
	status, out := queryWindowsInfo(file, fileAlternateNameInformation, buffer[:])
	switch status {
	case windows.STATUS_OBJECT_NAME_NOT_FOUND:
		return decodeAlternateName(nil, true)
	case windows.STATUS_SUCCESS:
		return decodeAlternateName(out, false)
	default:
		return "", alternateUnknown
	}
}

func readWindowsCaseMode(file nativeFile) windowsCaseMode {
	var buffer [1]uint32
	status, out := queryWindowsInfo(file, windows.FileCaseSensitiveInformation, buffer[:])
	if status == windows.STATUS_SUCCESS && len(out) == 4 {
		switch binary.LittleEndian.Uint32(out) {
		case 0:
			return windowsCaseInsensitive
		case 1: // FILE_CS_FLAG_CASE_SENSITIVE_DIR
			return windowsCaseSensitive
		}
	}
	return windowsCaseUnknown
}

func nativeWindowsNames(file nativeFile, parentPath string) (windowsNames, error) {
	// FILE_NAME_NORMALIZED | VOLUME_NAME_NT ties the name to the native
	// device without depending on which DOS letter Windows reports.
	const volumeNameNT = 2
	const maxName = 64 + MaxPathDepth*256
	buffer := make([]uint16, len(parentPath)+256)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(file), &buffer[0], uint32(len(buffer)), volumeNameNT)
	if err == nil && n >= uint32(len(buffer)) && n <= maxName {
		buffer = make([]uint16, n)
		n, err = windows.GetFinalPathNameByHandle(windows.Handle(file), &buffer[0], uint32(len(buffer)), volumeNameNT)
	}
	if err != nil || n == 0 || n >= uint32(len(buffer)) || n >= maxName {
		return windowsNames{}, errAliasUnverified
	}
	actual, valid := strictUTF16(buffer[:n])
	directory, primary, found := strings.CutLast(actual, `\`)
	// The native path must agree with the primary names independently
	// obtained from the retained parent chain. Device names are ASCII.
	if !valid || !found || !sameWindowsNativePath(directory, parentPath) || !validNativePath(`C:\`+primary) {
		return windowsNames{}, errAliasUnverified
	}
	alternate, state := readWindowsAlternate(file)
	return windowsNames{primary, alternate, state}, nil
}

func sameWindowsNativePath(first, second string) bool {
	const devicePrefix = `\Device\HarddiskVolume`
	if len(first) < len(devicePrefix) || len(second) < len(devicePrefix) {
		return false
	}
	// The device portion was already verified by the guarded open.
	return strings.EqualFold(first[:len(devicePrefix)], second[:len(devicePrefix)]) &&
		first[len(devicePrefix):] == second[len(devicePrefix):]
}

func (p *parent) readRoute() (windowsRoute, error) {
	route := windowsRoute{device: p.device, primaryPath: p.device,
		dirs: make([]windowsDirectoryEvidence, 0, len(p.chain))}
	for i, dir := range p.chain {
		id, _, err := dir.inspect(true)
		if err != nil || id.volume != p.id.volume {
			return windowsRoute{}, errAliasUnverified
		}
		var names windowsNames
		if i > 0 {
			names, err = nativeWindowsNames(dir, route.primaryPath)
			if err != nil {
				return windowsRoute{}, err
			}
			component := windowsComponent{names, route.dirs[i-1].mode}
			if component.compare(p.parts[i-1]) == nameDifferent {
				return windowsRoute{}, errAliasChanged
			}
			route.primaryPath += `\` + names.primary
		}
		route.dirs = append(route.dirs, windowsDirectoryEvidence{id, names, readWindowsCaseMode(dir)})
	}
	if route.dirs[len(route.dirs)-1].id != p.id || fixedWindowsDevice(p.drive) != p.device {
		return windowsRoute{}, errAliasChanged
	}
	return route, nil
}

func (p *parent) verifyScope(approved *parent) error {
	if !p.route.same(approved.route) {
		return errAliasChanged
	}
	return nil
}

type candidateEvidence = windowsCandidateEvidence

func (p *parent) resourceEvidence(file nativeFile, path string) (candidateEvidence, error) {
	route, err := p.readRoute()
	if err != nil {
		return candidateEvidence{}, err
	}
	if !route.same(p.route) {
		return candidateEvidence{}, errAliasChanged
	}
	id, _, err := file.inspect(false)
	if err != nil || id.volume != p.id.volume {
		return candidateEvidence{}, errAliasUnverified
	}
	names, err := nativeWindowsNames(file, route.primaryPath)
	component := windowsComponent{names, route.dirs[len(route.dirs)-1].mode}
	if err == nil && component.compare(filepath.Base(path)) == nameDifferent {
		return candidateEvidence{}, errAliasChanged
	}
	return candidateEvidence{route, id, names}, err
}

func queryWindowsDrive(drive string) string {
	if len(drive) != 2 || drive[1] != ':' {
		return ""
	}
	var buffer [4096]uint16
	n, err := windows.QueryDosDevice(windows.StringToUTF16Ptr(drive), &buffer[0], uint32(len(buffer)))
	if err != nil || n < 2 || n > uint32(len(buffer)) {
		return ""
	}
	for i, unit := range buffer[:n] {
		if unit == 0 {
			device, _ := strictUTF16(buffer[:i])
			return device
		}
	}
	return ""
}

func fixedWindowsDevice(drive string) string {
	if windows.GetDriveType(windows.StringToUTF16Ptr(drive+`\`)) != windows.DRIVE_FIXED {
		return ""
	}
	if device := queryWindowsDrive(drive); localDiskDevice.MatchString(device) {
		return strings.ToUpper(device)
	}
	return ""
}

// The snapshots record only reference drives that were relevant to the
// candidate. QueryDosDevice reads namespace metadata without opening any
// path mentioned by a resource directive.
type resourceMappings struct {
	targets [26]string
	known   [26]bool
}

func (m *resourceMappings) target(letter byte) string {
	index := int(letter - 'A')
	if !m.known[index] {
		m.known[index] = true
		m.targets[index] = queryWindowsDrive(string(letter) + ":")
	}
	return m.targets[index]
}

func (m resourceMappings) verify() error {
	for index, queried := range m.known {
		if queried && queryWindowsDrive(string('A'+byte(index))+":") != m.targets[index] {
			return errAliasChanged
		}
	}
	return nil
}

func (a *approval) revalidateAdmission(scope *parent, path string, mappings resourceMappings) error {
	file, _, err := scope.openFile(filepath.Base(path), false, identity{})
	if err != nil {
		return errAliasChanged
	}
	_, err = a.verifyEvidence(scope, file, path)
	if closeErr := file.close(); closeErr != nil && err == nil {
		err = errAliasUnverified
	}
	if err != nil {
		return err
	}
	return mappings.verify()
}

func (m *resourceMappings) reference(letter byte, path string) (string, string) {
	var seen [26]bool
	for !seen[letter-'A'] {
		seen[letter-'A'] = true
		target := m.target(letter)
		if localDiskDevice.MatchString(target) {
			return strings.ToUpper(target), path
		}
		// A DOS drive may be mapped to a directory on a drive. Expand only
		// literal drive mappings. The candidate guard still refuses SUBST.
		offset, ok := strings.CutPrefix(target, `\??\`)
		if !ok || !validNativePath(offset) {
			break
		}
		path = strings.ReplaceAll(offset[3:], "/", `\`) + `\` + path
		if len(path) > MaxPathDepth*255*4+64 || strings.Count(path, `\`) >= MaxPathDepth {
			break
		}
		letter = byte(upperASCII(rune(offset[0])))
	}
	return "", path
}

func (e candidateEvidence) screen(excluded *sensitivePaths, pin *nativeFile) (mappings resourceMappings, err error) {
	if err := excluded.checkObject(e.id); err != nil {
		return mappings, err
	}
	if err := e.screenNames(); err != nil {
		if _, blocked := err.(*AccessError); blocked {
			return mappings, excluded.rememberObject(e.id, nil, pin)
		}
		return mappings, err
	}
	if excluded == nil || len(excluded.paths) == 0 {
		return mappings, nil
	}

	dirs := e.route.dirs
	components := make([]windowsComponent, 0, len(dirs))
	for i := 1; i < len(dirs); i++ {
		components = append(components, windowsComponent{dirs[i].names, dirs[i-1].mode})
	}
	components = append(components, windowsComponent{e.names, dirs[len(dirs)-1].mode})
	match := nameDifferent
	var proved []string
	for reference := range excluded.paths {
		relative := reference[3:] // Stored Windows references are validated absolute DOS paths.
		if compareWindowsRoute(components, relative, namePossible) == nameDifferent {
			continue
		}
		device, expanded := mappings.reference(byte(upperASCII(rune(reference[0]))), relative)
		relation := windowsVolumeMatch(e.route.device, device)
		if relation == namePossible {
			expanded = relative
		}
		relation = compareWindowsRoute(components, expanded, relation)
		match = max(match, relation)
		if relation == nameEquivalent {
			proved = append(proved, reference)
		}
	}
	if len(proved) != 0 {
		return mappings, excluded.rememberObject(e.id, proved, pin)
	}
	if match == namePossible {
		return mappings, errAliasUnverified
	}
	return mappings, nil
}
