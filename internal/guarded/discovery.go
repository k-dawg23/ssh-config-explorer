package guarded

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

const (
	MaxDiscoveryEntries     = 4096
	MaxDiscoveryDirectories = 256
	MaxIncludeMatches       = 128
)

// DirectoryRequest names an exact directory requiring separate metadata consent.
type DirectoryRequest struct {
	Path   string
	Origin config.Location
}

type entryKind uint8

const (
	otherEntry entryKind = iota
	directoryEntry
	unresolvedEntry
)

type directoryName struct {
	name  string
	kind  entryKind
	id    identity
	names windowsNames
}

type directoryObservation struct {
	path  string
	id    identity
	names windowsNames
}

// Candidate is a path for individual content review. An observed identity is
// meaningful only within the directory grant that produced it.
type Candidate struct {
	Request FileRequest
	id      identity
}

// ReviewCandidate reopens candidate metadata to pin the exact object for a
// separate content decision. Discovery alone issues no content permission.
func (s *Session) ReviewCandidate(candidate Candidate) (Review, error) {
	return s.reviewFile(candidate.Request, candidate.id)
}

type Expansion struct {
	Candidates  []Candidate
	Directories []DirectoryRequest
	Diagnostics []config.Diagnostic
	Incomplete  bool
	stopped     bool
}

// Discovery holds aggregate metadata accounting for one load or refresh.
// Reuse it across every Include occurrence in that operation. The session
// serialises discovery with review, revocation and native identity checks.
type Discovery struct {
	session    *Session
	home       string
	homeIssue  string
	accounting Accounting
	budget     *loadBudget
}

// NewDiscovery joins the current root load and shares its accounting limits.
func (s *Session) NewDiscovery(accounting Accounting) *Discovery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.newDiscovery(accounting)
}

// NewRefresh starts a new budget for the same root. Existing exclusions and
// grants survive. Outstanding discoveries from the previous load are stale.
func (s *Session) NewRefresh(accounting Accounting) (*Discovery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.rootDecision(); err != nil {
		return nil, err
	}
	s.budget = &loadBudget{refresh: true}
	return s.newDiscovery(accounting), nil
}

func (s *Session) newDiscovery(accounting Accounting) *Discovery {
	home, _ := os.UserHomeDir()
	home, issue := resolveIncludeHome(home, accountHome)
	return &Discovery{session: s, home: home, homeIssue: issue, accounting: accounting, budget: s.budget}
}

// current requires the session lock.
func (d *Discovery) current() error {
	switch {
	case d.session.closed:
		return &AccessError{Status: Closed}
	case d.budget != d.session.budget:
		return &AccessError{Status: Invalidated}
	case d.budget == nil:
		return &AccessError{Status: RootRequired}
	}
	return nil
}

// Discover expands one argument using only the supplied directory grants.
// Directory keys are the exact absolute paths returned in DirectoryRequest.
// A literal outside granted scope is returned for individual file review
// without probing that target.
func (d *Discovery) Discover(argument string, origin config.Location, grants map[string]Review) Expansion {
	return d.discover(argument, origin, grants, false)
}

// The synthetic traversal and native tests can exercise the Windows matcher
// while reference-dependent wildcard results remain unavailable to callers.
func (d *Discovery) discover(argument string, origin config.Location, grants map[string]Review, synthetic bool) Expansion {
	return d.discoverWithPolicy(argument, origin, grants, synthetic, false, nil)
}

func (d *Discovery) discoverWithExclusions(argument string, origin config.Location, grants map[string]Review, synthetic bool, excluded *sensitivePaths) Expansion {
	return d.discoverWithPolicy(argument, origin, grants, synthetic, excluded != nil, excluded)
}

func (d *Discovery) discoverWithPolicy(argument string, origin config.Location, grants map[string]Review, synthetic, aliasAware bool, excluded *sensitivePaths) Expansion {
	d.session.mu.Lock()
	defer d.session.mu.Unlock()
	exp := expansion{discovery: d, origin: origin, grants: grants, excluded: excluded, aliasAware: aliasAware || len(d.session.exclusions.paths) != 0}
	if err := d.current(); err != nil {
		exp.access(err)
		exp.result.stopped = true
		return exp.result
	}
	if exp.excluded == nil {
		exp.excluded = &d.session.exclusions
	}
	if exp.excluded.full {
		exp.warn("include_budget_exhausted", "The root's exclusion ledger capacity is exhausted.")
		exp.result.stopped = true
		return exp.result
	}
	if d.budget.exhausted {
		exp.warn("include_discovery_limit", "The load's discovery budget is exhausted.")
		exp.result.stopped = true
		return exp.result
	}
	target, code := interpretInclude(d.home, argument)
	if code != "" {
		if code == "include_profile_unavailable" && d.homeIssue != "" {
			exp.warn(d.homeIssue, "The configured home differs from the local account profile.")
			return exp.result
		}
		exp.warn(code, "Include path cannot be interpreted within the supported path rules.")
		return exp.result
	}
	if origin.Source == "" || origin.Line < 1 {
		exp.warn("invalid_include_origin", "Include origin is missing.")
		return exp.result
	}
	last := target.parts[len(target.parts)-1]
	if !last.glob && !allowedName(last.name) {
		if exp.reserve(FileAttempts) {
			exp.exclusion()
		}
		exp.result.stopped = d.budget.exhausted || exp.excluded.full
		return exp.result
	}
	if err := d.session.rootDecision(); err != nil {
		exp.access(err)
		return exp.result
	}
	for _, part := range target.parts {
		if part.glob && runtime.GOOS == "windows" && !synthetic {
			exp.warn("include_glob_semantics_unverified", "Windows OpenSSH wildcard semantics await native reference verification.")
			return exp.result
		}
	}
	exp.expand(target.base, target.parts, directoryObservation{})
	if d.budget.exhausted || exp.excluded.full || exp.matchLimit {
		exp.result.Candidates = nil
	}
	exp.result.stopped = d.budget.exhausted || exp.excluded.full
	slices.SortFunc(exp.result.Candidates, func(a, b Candidate) int {
		return strings.Compare(a.Request.Path, b.Request.Path)
	})
	if exp.wildcard && !exp.result.Incomplete && len(exp.result.Candidates) == 0 {
		exp.result.Diagnostics = append(exp.result.Diagnostics,
			config.Diagnostic{Code: "include_unmatched", Severity: config.Info, Location: origin, Message: "Include pattern matched no files."})
	}
	return exp.result
}

type expansion struct {
	discovery  *Discovery
	origin     config.Location
	grants     map[string]Review
	excluded   *sensitivePaths
	aliasAware bool
	result     Expansion
	wildcard   bool
	matches    int
	matchLimit bool
}

func (e *expansion) warn(code, message string) {
	e.result.Incomplete = true
	e.result.Diagnostics = append(e.result.Diagnostics,
		config.Diagnostic{Code: code, Severity: config.Warning, Location: e.origin, Message: message})
}

func (e *expansion) access(err error) {
	var access *AccessError
	if errors.Is(err, errLookupUnverified) {
		e.warn("include_"+string(LookupUnverified), lookupUnverifiedMessage)
	} else if errors.Is(err, errAliasUnverified) || errors.Is(err, errAliasChanged) {
		status := guardAccessError(err).Status
		e.warn("include_"+string(status), aliasMessage(status))
	} else if errors.As(err, &access) {
		message := "Include access is unresolved under the current session grants."
		if access.Status == ResourceExcluded {
			message = "Include is excluded by the SSH resource policy."
		}
		e.warn("include_"+string(access.Status), message)
	} else {
		e.warn("include_guard_rejected", "Include metadata could not be verified by the native guard.")
	}
}

func (e *expansion) directory(dir string, observed directoryObservation) (*parent, Review) {
	if !ValidPath(dir) {
		e.warn("include_directory_unsupported", "Directory is outside the supported discovery scope.")
		return nil, Review{}
	}
	ticket, ok := e.grants[dir]
	if !ok {
		e.result.Directories = append(e.result.Directories, DirectoryRequest{dir, e.origin})
		e.warn("include_directory_consent", "Include requires consent to discover this directory.")
		return nil, Review{}
	}
	r, err := e.discovery.session.directoryApproval(ticket, dir)
	if err != nil {
		e.access(err)
		return nil, Review{}
	}
	if !e.reserve(DiscoveryDirectories) {
		return nil, Review{}
	}
	if err := e.discovery.session.verifyRoot(); err != nil {
		e.access(err)
		return nil, Review{}
	}
	handle, err := e.discovery.session.verifiedDirectory(r, dir)
	if err != nil {
		e.access(err)
		return nil, Review{}
	}
	if observed.id != (identity{}) {
		if err := handle.verifyObservedDirectory(observed); err != nil {
			e.access(errors.Join(err, handle.close()))
			return nil, Review{}
		}
	}
	return handle, ticket
}

func (e *expansion) reserve(resource Resource) bool {
	d := e.discovery
	if d.budget.reserve(resource, d.accounting) {
		return true
	}
	if resource == FileAttempts {
		e.warn("include_budget_exhausted", "The load's file processing budget is exhausted.")
	} else {
		e.warn("include_discovery_limit", "The load's discovery budget is exhausted.")
	}
	return false
}

func (e *expansion) stopped() bool {
	return e.discovery.budget.exhausted || (e.excluded != nil && e.excluded.full)
}

func (e *expansion) expand(dir string, parts []includeComponent, observed directoryObservation) {
	if e.stopped() || e.matchLimit {
		return
	}
	part := parts[0]
	rest := parts[1:]
	if !part.glob {
		if len(rest) == 0 {
			e.literal(dir, part.name, observed)
		} else {
			e.expand(filepath.Join(dir, part.name), rest, observed)
		}
		return
	}
	e.wildcard = true
	handle, ticket := e.directory(dir, observed)
	if handle == nil {
		return
	}
	defer e.close(handle)
	defer e.verifyExpansionDirectory(ticket, dir, len(e.result.Candidates), len(e.result.Directories))
	var names []directoryName
	err := handle.listNames(func(entry directoryName) bool {
		if !e.reserve(DiscoveryEntries) {
			return false
		}
		name := entry.name
		if name == "" {
			e.warn("include_entry_unsupported", "A directory entry has an unsupported native name.")
			return true
		}
		if strings.HasPrefix(name, ".") && !strings.HasPrefix(part.name, ".") {
			return true
		}
		if ok, _ := path.Match(part.name, name); ok {
			names = append(names, entry)
		}
		return true
	}, e.aliasAware)
	if errors.Is(err, errLookupUnverified) || errors.Is(err, errAliasUnverified) || errors.Is(err, errAliasChanged) {
		e.access(err)
		return
	}
	if err != nil {
		e.warn("include_enumeration_incomplete", "Guarded directory enumeration did not complete.")
		return
	}
	if e.stopped() {
		return
	}
	slices.SortFunc(names, func(a, b directoryName) int { return strings.Compare(a.name, b.name) })
	for _, entry := range names {
		name := entry.name
		target := filepath.Join(dir, name)
		if !utf8.ValidString(name) || !ValidPath(target) {
			e.warn("include_entry_unsupported", "A matching directory entry has an unsupported path.")
			if len(rest) == 0 && (!e.countMatch() || !e.reserve(FileAttempts)) {
				return
			}
			continue
		}
		if len(rest) == 0 {
			e.pinMatch(handle, ticket, target, entry, true, false)
		} else if entry.kind == directoryEntry {
			// The listing type is a hint. Every later open revalidates native
			// directory type, mount boundaries and identity against consent.
			e.expand(target, rest, directoryObservation{target, entry.id, entry.names})
		} else if entry.kind == unresolvedEntry {
			e.warn("include_entry_unsupported", "A matching intermediate entry cannot be traversed safely.")
		}
		if e.stopped() || e.matchLimit {
			return
		}
	}
}

// Verify that the enumerated handle still belongs to the consented pathname
// before releasing results. Candidate review checks the identities again.
func (e *expansion) verifyExpansionDirectory(ticket Review, path string, candidates, directories int) {
	if e.stopped() || e.matchLimit {
		return
	}
	if _, err := e.discovery.session.checkDirectory(ticket, path); err != nil {
		e.result.Candidates = e.result.Candidates[:candidates]
		e.result.Directories = e.result.Directories[:directories]
		e.access(err)
	}
}

func (e *expansion) close(dir *parent) {
	if err := dir.close(); err != nil {
		e.warn("include_guard_rejected", "The discovery handle could not be closed.")
	}
}

func (e *expansion) literal(dir, name string, observed directoryObservation) {
	target := filepath.Join(dir, name)
	discovered := observed.path != ""
	if !e.reserve(FileAttempts) {
		return
	}
	if e.excluded.blocks(target) {
		if !discovered || e.countMatch() {
			e.exclusion()
		}
		return
	}
	if _, granted := e.grants[dir]; !discovered && !granted {
		if err := e.discovery.session.verifyRoot(); err != nil {
			e.access(err)
			return
		}
		e.result.Candidates = append(e.result.Candidates, Candidate{Request: FileRequest{Path: target, Origin: e.origin}})
		return
	}
	handle, ticket := e.directory(dir, observed)
	if handle == nil {
		return
	}
	defer e.close(handle)
	defer e.verifyExpansionDirectory(ticket, dir, len(e.result.Candidates), len(e.result.Directories))
	e.pinMatch(handle, ticket, target, directoryName{}, false, discovered)
}

func (e *expansion) countMatch() bool {
	if e.matches >= MaxIncludeMatches {
		e.matchLimit = true
		e.warn("include_match_limit", "Include argument exceeds the per-argument match limit.")
		return false
	}
	e.matches++
	return true
}

func (e *expansion) pinMatch(dir *parent, ticket Review, target string, expected directoryName, listed, suffix bool) {
	if listed && (!e.countMatch() || !e.reserve(FileAttempts)) {
		return
	}
	if e.excluded.blocks(target) {
		e.exclusion()
		return
	}
	pin, id, err := dir.openFile(filepath.Base(target), false, identity{})
	if suffix && errors.Is(err, fs.ErrNotExist) {
		// A missing literal suffix is an ordinary wildcard non-match.
		return
	}
	if err != nil {
		if suffix && !e.countMatch() {
			return
		}
		if errors.Is(err, fs.ErrNotExist) {
			e.warn("include_missing", "A listed entry or literal Include is missing.")
		} else {
			e.access(err)
		}
		return
	}
	if expected.id != (identity{}) && id != expected.id {
		e.access(errors.Join(ErrDenied, pin.close()))
		return
	}
	if suffix && !e.countMatch() {
		if err := pin.close(); err != nil {
			e.access(err)
		}
		return
	}
	if err = e.excluded.checkObject(id); err == nil {
		var evidence candidateEvidence
		evidence, err = dir.resourceEvidence(pin, target)
		if err == nil {
			err = evidence.corroborate(expected.names)
		}
		if err == nil {
			_, err = evidence.screen(e.excluded, &pin)
		}
	}
	err = errors.Join(err, closeCandidatePin(pin))
	if err != nil {
		e.access(err)
		return
	}
	req := FileRequest{Path: target, Origin: e.origin, Directory: ticket}
	e.result.Candidates = append(e.result.Candidates, Candidate{req, id})
}

func (e *expansion) exclusion() {
	e.access(&AccessError{Status: ResourceExcluded})
}
