package guarded

import "path/filepath"

// Resource is an accounting unit for one load or refresh.
type Resource uint8

const (
	FileAttempts Resource = iota
	InputBytes
	DiscoveryDirectories
	DiscoveryEntries
)

// Accounting reserves work before it happens. File attempts include rejected
// native opens. A read must reserve its byte bound before it can consume data.
type Accounting interface {
	Reserve(resource Resource, count int) bool
}

// Load checks session consent and native identity. A verified request ends
// with ClassificationUnavailable. Production loading stays closed
// until sensitive-resource exclusions, classification and budgets are mandatory.
func (s *Session) Load(ticket Review, req FileRequest, accounting Accounting) error {
	return s.withApprovedFile(ticket, req, accounting, func(*approval, string) error {
		return &AccessError{Status: ClassificationUnavailable}
	})
}

// withApprovedFile serialises permission checks and native work against
// revocation and session changes. The file is borrowed for this call only.
func (s *Session) withApprovedFile(ticket Review, req FileRequest, accounting Accounting, use func(*approval, string) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fileDecision(ticket, req, accounting, false, use)
}

// fileDecision requires the session lock. Traversal prepays file attempts
// when it counts the root or discovers an Include candidate.
func (s *Session) fileDecision(ticket Review, req FileRequest, accounting Accounting, prepaid bool, use func(*approval, string) error) error {
	r, err := s.lookup(ticket)
	if err != nil {
		return err
	}
	if r.file == nil {
		return &AccessError{Status: InvalidRequest}
	}
	if !ValidPath(req.Path) {
		return &AccessError{Status: Invalidated, cause: s.retire(r, Invalidated)}
	}
	req.Path = filepath.Clean(req.Path)
	if !r.matches(req) {
		return &AccessError{Status: Invalidated, cause: s.retire(r, Invalidated)}
	}
	if r.status != FileApproved && r.status != BatchApproved {
		return &AccessError{Status: r.status}
	}
	if !prepaid && (accounting == nil || !accounting.Reserve(FileAttempts, 1)) {
		return &AccessError{Status: BudgetExhausted}
	}
	if err := s.checkExclusion(req.Path); err != nil {
		return err
	}
	if r != s.root {
		if err := s.verifyRoot(); err != nil {
			return err
		}
	}
	if _, err := s.discoveryScope(req); err != nil {
		return err
	}
	if err := r.file.verifyCandidate(req.Path, &s.exclusions); err != nil {
		return s.guardFailure(r, err)
	}
	err = use(r.file, req.Path)
	if _, structured := err.(*AccessError); err != nil && !structured {
		return s.guardFailure(r, err)
	}
	return err
}
