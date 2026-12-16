package guarded

import (
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

func allowedName(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	if strings.HasPrefix(name, "id_") || strings.HasPrefix(name, "ssh_host_") {
		return false
	}
	switch filepath.Ext(name) {
	case ".pub", ".pem", ".key", ".ppk", ".crt", ".cer", ".der", ".p12",
		".pfx", ".krl", ".sock", ".dll", ".so", ".dylib", ".exe":
		return false
	}
	switch name {
	case "authorized_keys", "authorized_keys2", "known_hosts", "known_hosts.old",
		"known_hosts2", "known_hosts2.old", "ssh_known_hosts", "ssh_known_hosts.old",
		"ssh_known_hosts2", "ssh_known_hosts2.old", "authorized_principals",
		"moduli", "sshrc", "rc":
		return false
	}
	return true
}

type sensitivePaths map[string]struct{}

func resourcePathKey(path string) string {
	path = filepath.Clean(path)
	if runtime.GOOS == "windows" {
		// Use the same Unicode equivalence classes as strings.EqualFold.
		path = strings.Map(func(r rune) rune {
			minimum := r
			for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
				minimum = min(minimum, next)
			}
			return minimum
		}, path)
	}
	return path
}

func (s sensitivePaths) blocks(path string) bool {
	if !allowedName(path) {
		return true
	}
	if len(s) == 0 {
		return false
	}
	_, blocked := s[resourcePathKey(path)]
	return blocked
}

// Record paths from an admitted source before walking any of its Includes.
// All branches contribute exclusions. No resource path is probed or opened.
func (s sensitivePaths) collect(content []byte, source config.Source, home, workDir string) {
	from := filepath.Dir(string(source.ID))
	config.VisitResourceReferences(content, func(argument string) {
		s.addReference(argument, home, workDir, from)
	})
}

func (s sensitivePaths) addReference(arg, home, workDir, from string) {
	if arg == "" || strings.EqualFold(arg, "none") || strings.ContainsAny(arg, "$%") {
		return
	}
	if arg = filepath.ToSlash(arg); strings.HasPrefix(arg, "~/") {
		if home != "" {
			s.add(filepath.Join(home, filepath.FromSlash(arg[2:])))
		}
		return
	}
	path := filepath.FromSlash(arg)
	if filepath.IsAbs(path) {
		s.add(path)
		return
	}
	if strings.HasPrefix(arg, "~") || strings.HasPrefix(arg, "/") || filepath.VolumeName(path) != "" {
		return
	}
	// Relative resource settings do not provide an absolute path. Exclude
	// plausible local spellings without resolving or using the resource.
	for _, base := range []string{from, workDir, home, filepath.Join(home, ".ssh")} {
		if filepath.IsAbs(base) {
			s.add(filepath.Join(base, path))
		}
	}
}

func (s sensitivePaths) add(path string) {
	path = filepath.Clean(path)
	if ValidPath(path) {
		s[resourcePathKey(path)] = struct{}{}
	}
}
