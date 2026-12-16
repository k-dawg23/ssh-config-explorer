package guarded

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"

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

// Each path retains its contributing sources. A pass marks evidence only
// after a source passes admission. Retiring evidence is a separate step.
type sensitivePaths struct {
	paths   map[string]map[config.SourceID]*byte
	objects map[identity]objectExclusion
	size    int
	full    bool
}

type objectExclusion struct {
	pin        nativeFile
	references []string // empty for a recognised native filename
}

func (s *sensitivePaths) blocks(path string) bool {
	return !allowedName(path) || s.blocksReference(path)
}

func (s *sensitivePaths) blocksReference(path string) bool {
	return s != nil && s.paths[filepath.Clean(path)] != nil
}

func (s *sensitivePaths) checkObject(id identity) error {
	if s == nil {
		return nil
	}
	if s.full {
		return &AccessError{Status: BudgetExhausted}
	}
	if _, blocked := s.objects[id]; blocked {
		return &AccessError{Status: ResourceExcluded}
	}
	return nil
}

// Record paths from an admitted source before walking any of its Includes.
// All branches contribute exclusions. No resource path is probed or opened.
func (s *sensitivePaths) collect(content []byte, source config.Source, home, workDir string, pass *byte) error {
	from := filepath.Dir(string(source.ID))
	config.VisitResourceReferences(content, func(argument string) {
		s.addReferenceFrom(argument, home, workDir, from, source.ID, pass)
	})
	return s.checkObject(identity{})
}

func (s *sensitivePaths) addReferenceFrom(arg, home, workDir, from string, source config.SourceID, pass *byte) {
	if s.full {
		return
	}
	add := func(path string) { s.record(path, source, pass) }
	if arg == "" || strings.EqualFold(arg, "none") || strings.ContainsAny(arg, "$%") {
		return
	}
	if arg = filepath.ToSlash(arg); strings.HasPrefix(arg, "~/") {
		if home != "" {
			add(filepath.Join(home, filepath.FromSlash(arg[2:])))
		}
		return
	}
	path := filepath.FromSlash(arg)
	if filepath.IsAbs(path) {
		add(path)
		return
	}
	if strings.HasPrefix(arg, "~") || strings.HasPrefix(arg, "/") || filepath.VolumeName(path) != "" {
		return
	}
	// Relative resource settings do not provide an absolute path. Exclude
	// plausible local spellings without resolving or using the resource.
	for _, base := range []string{from, workDir, home, filepath.Join(home, ".ssh")} {
		if filepath.IsAbs(base) {
			add(filepath.Join(base, path))
		}
	}
}

// Charge retained path and provenance strings against the existing input
// ceiling. A refusal is sticky for this root because evidence was omitted.
func (s *sensitivePaths) record(path string, source config.SourceID, pass *byte) {
	path = filepath.Clean(path)
	if s.full || !ValidPath(path) {
		return
	}
	contributors := s.paths[path]
	if _, exists := contributors[source]; !exists {
		cost := len(path) + len(source)
		if cost > MaxInputBytes-s.size {
			s.full = true
			return
		}
		s.size += cost
		if contributors == nil {
			if s.paths == nil {
				s.paths = make(map[string]map[config.SourceID]*byte)
			}
			contributors = make(map[config.SourceID]*byte)
			s.paths[strings.Clone(path)] = contributors
		}
	}
	contributors[config.SourceID(strings.Clone(string(source)))] = pass
}

// Take ownership of the verified metadata handle. Keeping it live prevents
// a retired native object ID from being reused while the exclusion applies.
func (s *sensitivePaths) rememberObject(id identity, references []string, pin *nativeFile) error {
	if s != nil && pin != nil {
		if err := s.checkObject(id); err != nil {
			return err
		}
		cost := 0
		for _, reference := range references {
			cost += len(reference)
		}
		if len(s.objects) == MaxFileAttempts || cost > MaxInputBytes-s.size {
			s.full = true
			return &AccessError{Status: BudgetExhausted}
		}
		if s.objects == nil {
			s.objects = make(map[identity]objectExclusion)
		}
		s.objects[id] = objectExclusion{*pin, references}
		s.size += cost
		*pin = 0
	}
	return &AccessError{Status: ResourceExcluded}
}

func (s *sensitivePaths) finishRefresh(pass *byte, visited map[config.SourceID]struct{}, excludedBranches bool) error {
	for path, contributors := range s.paths {
		previousCount := len(contributors)
		for source, seen := range contributors {
			_, revalidated := visited[source]
			if seen != pass && (revalidated || !excludedBranches) {
				delete(contributors, source)
				s.size -= len(path) + len(source)
			}
		}
		if len(contributors) == 0 {
			delete(s.paths, path)
		} else if len(contributors) != previousCount {
			current := make(map[config.SourceID]*byte, len(contributors))
			for source, seen := range contributors {
				current[source] = seen
			}
			s.paths[path] = current
		}
	}
	var err error
	for id, proof := range s.objects {
		if len(proof.references) == 0 {
			continue
		}
		kept := proof.references[:0]
		for _, reference := range proof.references {
			if s.paths[reference] != nil {
				kept = append(kept, reference)
			} else {
				s.size -= len(reference)
			}
		}
		clear(proof.references[len(kept):])
		if len(kept) == 0 {
			err = errors.Join(err, proof.pin.close())
			delete(s.objects, id)
		} else if len(kept) != len(proof.references) {
			proof.references = slices.Clone(kept)
			s.objects[id] = proof
		}
	}
	return err
}

func (s *sensitivePaths) clear() error {
	var err error
	for _, proof := range s.objects {
		err = errors.Join(err, proof.pin.close())
	}
	*s = sensitivePaths{}
	return err
}
