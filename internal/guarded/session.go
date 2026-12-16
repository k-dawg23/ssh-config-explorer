package guarded

import (
	"errors"
	"path/filepath"
	"sync"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

// Status describes a review decision or a reason an operation is incomplete.
type Status string

const (
	Pending                   Status = "pending"
	DirectoryApproved         Status = "directory_approved"
	FileApproved              Status = "file_approved"
	BatchApproved             Status = "batch_approved"
	Denied                    Status = "denied"
	Cancelled                 Status = "cancelled"
	Expired                   Status = "expired"
	Invalidated               Status = "invalidated"
	Closed                    Status = "closed"
	InvalidRequest            Status = "invalid_request"
	RootRequired              Status = "root_required"
	GuardRejected             Status = "guard_rejected"
	LookupUnverified          Status = "linux_lookup_unverified"
	AliasUnverified           Status = "windows_alias_unverified"
	AliasChanged              Status = "windows_alias_changed"
	BudgetExhausted           Status = "budget_exhausted"
	ClassificationUnavailable Status = "classification_unavailable"
	ResourceExcluded          Status = "resource_excluded"
	ProhibitedContent         Status = "prohibited_content"
	AmbiguousContent          Status = "ambiguous_content"
	FileTooLarge              Status = "file_too_large"
)

// AccessError reports a stable status without including a pathname or file data.
// Its cause is available for internal verification with errors.Is and errors.As.
type AccessError struct {
	Status Status
	cause  error
}

func (e *AccessError) Error() string { return string(e.Status) }
func (e *AccessError) Unwrap() error { return e.cause }

// Review identifies the exact native object and access context presented for a
// decision. The zero value grants no permission.
type Review struct {
	entry *review
}

// FileRequest describes the current access context. A zero Origin requests the
// explicitly selected root. An Include identifies its source line and, when
// discovered under a directory grant, supplies that review. A literal file can
// be individually reviewed without a directory discovery grant.
type FileRequest struct {
	Path      string
	Origin    config.Location
	Directory Review
}

type review struct {
	epoch  *byte
	status Status
	req    FileRequest
	file   *approval
	dir    *parent
}

func (r *review) matches(req FileRequest) bool {
	return samePath(r.req.Path, req.Path) && r.req.Origin == req.Origin && r.req.Directory == req.Directory
}

// Session owns all authorisation state and native metadata pins. Its zero
// value can accept a root selection. A Session must not be copied after use.
type Session struct {
	mu          sync.Mutex
	walkMu      sync.Mutex
	root        *review
	epoch       *byte
	active      map[*review]struct{}
	budget      *loadBudget
	exclusions  sensitivePaths
	revocations uint64
	closed      bool
}

// SelectRoot replaces the previous session and pins the selected file using
// metadata only. Its returned review requires a separate content decision.
// Even an unusable replacement retires the previous root and grants.
func (s *Session) SelectRoot(path string) (Review, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Review{}, &AccessError{Status: Closed}
	}
	if err := s.reset(Invalidated); err != nil {
		return Review{}, err
	}
	if !ValidPath(path) {
		return Review{}, &AccessError{Status: InvalidRequest}
	}
	path = filepath.Clean(path)
	file, err := pinFile(path)
	if err != nil {
		return Review{}, guardAccessError(err)
	}
	s.epoch = new(byte)
	s.budget = new(loadBudget)
	s.root = &review{epoch: s.epoch, status: Pending, req: FileRequest{Path: path}, file: file}
	s.active = map[*review]struct{}{s.root: {}}
	return Review{s.root}, nil
}

// ReviewDirectory pins the exact directory for bounded metadata discovery.
// This operation takes no directory listing and opens no file for data access.
func (s *Session) ReviewDirectory(path string) (Review, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyRoot(); err != nil {
		return Review{}, err
	}
	if !ValidPath(path) {
		return Review{}, &AccessError{Status: InvalidRequest}
	}
	path = filepath.Clean(path)
	dir, err := openParent(path)
	for r := range s.active {
		if r.dir == nil || !samePath(r.req.Path, path) {
			continue
		}
		if err == nil && dir.id != r.dir.id && r.req.Path != path {
			// A differently cased spelling may select a distinct object.
			continue
		}
		if err == nil && dir.id == r.dir.id && dir.verifyScope(r.dir) == nil {
			if err := dir.close(); err != nil {
				return Review{}, guardAccessError(err)
			}
			return Review{r}, nil
		}
		err = errors.Join(err, s.retire(r, Invalidated))
	}
	if err != nil {
		if dir != nil {
			err = errors.Join(err, dir.close())
		}
		return Review{}, guardAccessError(err)
	}
	if err := dir.keepIdentityPin(); err != nil {
		return Review{}, guardAccessError(errors.Join(err, dir.close()))
	}
	r := &review{epoch: s.epoch, status: Pending, req: FileRequest{Path: path}, dir: dir}
	s.active[r] = struct{}{}
	return Review{r}, nil
}

// ReviewFile pins an Include candidate and its parent through metadata-only access.
// Review the returned ticket before calling ApproveFile or ApproveBatch.
func (s *Session) ReviewFile(req FileRequest) (Review, error) {
	return s.reviewFile(req, identity{})
}

func (s *Session) reviewFile(req FileRequest, observed identity) (Review, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyRoot(); err != nil {
		return Review{}, err
	}
	if !ValidPath(req.Path) {
		return Review{}, &AccessError{Status: InvalidRequest}
	}
	req.Path = filepath.Clean(req.Path)
	if req.Origin.Source == "" || req.Origin.Line < 1 {
		return Review{}, &AccessError{Status: InvalidRequest}
	}
	directory, err := s.discoveryScope(req)
	if err != nil {
		return Review{}, err
	}
	file, err := pinCandidate(req.Path, &s.exclusions)
	var access *AccessError
	if errors.As(err, &access) && (access.Status == ResourceExcluded || access.Status == BudgetExhausted) {
		return Review{}, guardAccessError(err)
	}
	if err == nil && directory != nil && directory.dir.id != file.parent {
		// The discovery path changed between verification and the file pin.
		return Review{}, &AccessError{Status: GuardRejected, cause: errors.Join(
			ErrDenied, file.Close(), s.retire(directory, Invalidated))}
	}
	var existing *review
	for r := range s.active {
		if r.file == nil || !samePath(r.req.Path, req.Path) {
			continue
		}
		if file != nil && file.file != r.file.file && r.req.Path != req.Path {
			continue
		}
		if file == nil || file.parent != r.file.parent || file.file != r.file.file || file.evidence.verify(r.file.evidence) != nil {
			if r == s.root {
				err = errors.Join(err, ErrDenied)
			}
			err = errors.Join(err, s.retire(r, Invalidated))
		} else if r.matches(req) {
			existing = r
		}
	}
	if file != nil && observed != (identity{}) && file.file != observed {
		err = errors.Join(err, ErrDenied)
	}
	if err != nil {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
		return Review{}, guardAccessError(err)
	}
	if existing != nil {
		if err := file.Close(); err != nil {
			return Review{}, guardAccessError(err)
		}
		return Review{existing}, nil
	}
	r := &review{epoch: s.epoch, status: Pending, req: req, file: file}
	s.active[r] = struct{}{}
	return Review{r}, nil
}

// ApproveDirectory grants metadata discovery for one reviewed directory.
func (s *Session) ApproveDirectory(ticket Review) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.pending(ticket, true)
	if err != nil {
		return err
	}
	if err := s.verifyRoot(); err != nil {
		return err
	}
	if err := s.verifyDirectory(r, r.req.Path); err != nil {
		return err
	}
	r.status = DirectoryApproved
	return nil
}

// ApproveFile grants content permission for one reviewed file.
func (s *Session) ApproveFile(ticket Review) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.approveFiles([]Review{ticket}, FileApproved)
}

// ApproveBatch grants content permission to exactly the identified pending
// file reviews. A failed verification grants none of the batch.
func (s *Session) ApproveBatch(tickets ...Review) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.approveFiles(tickets, BatchApproved)
}

func (s *Session) approveFiles(tickets []Review, status Status) error {
	if len(tickets) == 0 {
		return &AccessError{Status: InvalidRequest}
	}
	seen := make(map[Review]struct{}, len(tickets))
	for _, ticket := range tickets {
		if _, duplicate := seen[ticket]; duplicate {
			return &AccessError{Status: InvalidRequest}
		}
		seen[ticket] = struct{}{}
		r, err := s.pending(ticket, false)
		if err != nil {
			return err
		}
		if r == s.root && status == BatchApproved {
			return &AccessError{Status: InvalidRequest}
		}
	}
	if tickets[0].entry != s.root {
		if err := s.verifyRoot(); err != nil {
			return err
		}
	}
	for _, ticket := range tickets {
		r := ticket.entry
		if _, err := s.discoveryScope(r.req); err != nil {
			return err
		}
		if err := s.checkExclusion(r.req.Path); err != nil {
			return err
		}
		if err := r.file.verifyCandidate(r.req.Path, &s.exclusions); err != nil {
			return s.guardFailure(r, err)
		}
	}
	for _, ticket := range tickets {
		ticket.entry.status = status
	}
	return nil
}

// CheckDirectory verifies an active grant for the requested directory.
// It performs metadata verification only.
func (s *Session) CheckDirectory(ticket Review, path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyRoot(); err != nil {
		return err
	}
	_, err := s.checkDirectory(ticket, path)
	return err
}

func (s *Session) checkDirectory(ticket Review, path string) (*review, error) {
	r, err := s.directoryApproval(ticket, path)
	if err != nil {
		return nil, err
	}
	if err := s.verifyDirectory(r, path); err != nil {
		return nil, err
	}
	return r, nil
}

// directoryApproval checks the consent before any directory metadata operation.
// The caller holds the session lock and must verify the native identity.
func (s *Session) directoryApproval(ticket Review, path string) (*review, error) {
	r, err := s.lookup(ticket)
	if err != nil {
		return nil, err
	}
	if r.dir == nil {
		return nil, &AccessError{Status: InvalidRequest}
	}
	if r.status != DirectoryApproved {
		return nil, &AccessError{Status: r.status}
	}
	if !ValidPath(path) || !samePath(r.req.Path, filepath.Clean(path)) {
		return nil, &AccessError{Status: InvalidRequest}
	}
	return r, nil
}

func (s *Session) discoveryScope(req FileRequest) (*review, error) {
	if req.Directory == (Review{}) {
		return nil, nil
	}
	return s.checkDirectory(req.Directory, filepath.Dir(req.Path))
}

func (s *Session) verifyDirectory(r *review, path string) error {
	dir, err := s.verifiedDirectory(r, path)
	if err != nil {
		return err
	}
	if err := dir.close(); err != nil {
		return s.guardFailure(r, err)
	}
	return nil
}

func (s *Session) verifiedDirectory(r *review, path string) (*parent, error) {
	dir, err := openParent(filepath.Clean(path))
	if err != nil {
		return nil, s.guardFailure(r, err)
	}
	if dir.id != r.dir.id {
		return nil, s.guardFailure(r, errors.Join(ErrDenied, dir.close()))
	}
	if err := dir.verifyScope(r.dir); err != nil {
		return nil, s.guardFailure(r, errors.Join(err, dir.close()))
	}
	return dir, nil
}

// Revoke denies, cancels, expires or invalidates a review. Revoking directory
// consent also retires its dependent file reviews. Expiry is an explicit
// lifecycle event so valid grants can survive refresh within the same session.
func (s *Session) Revoke(ticket Review, reason Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch reason {
	case Denied, Cancelled, Expired, Invalidated:
	default:
		return &AccessError{Status: InvalidRequest}
	}
	r, err := s.lookup(ticket)
	if err != nil {
		return err
	}
	s.revocations++
	if err := s.retire(r, reason); err != nil {
		return &AccessError{Status: reason, cause: err}
	}
	return nil
}

// Cancel retires the current selection and reviews. A new root can be selected.
func (s *Session) Cancel() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reset(Cancelled)
}

// Close retires all reviews and prevents the session from being restarted.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return s.reset(Closed)
}

func (s *Session) rootDecision() error {
	if s.closed {
		return &AccessError{Status: Closed}
	}
	if s.root == nil {
		return &AccessError{Status: RootRequired}
	}
	if s.root.status != FileApproved {
		return &AccessError{Status: s.root.status}
	}
	return nil
}

func (s *Session) checkExclusion(path string) error {
	if s.exclusions.full {
		return &AccessError{Status: BudgetExhausted}
	}
	if s.exclusions.blocksReference(path) {
		return &AccessError{Status: ResourceExcluded}
	}
	return nil
}

func (s *Session) verifyRoot() error {
	if err := s.rootDecision(); err != nil {
		return err
	}
	if err := s.checkExclusion(s.root.req.Path); err != nil {
		return err
	}
	if err := s.root.file.verifyCandidate(s.root.req.Path, &s.exclusions); err != nil {
		return s.guardFailure(s.root, err)
	}
	return nil
}

func (s *Session) lookup(ticket Review) (*review, error) {
	if s.closed {
		return nil, &AccessError{Status: Closed}
	}
	r := ticket.entry
	if r == nil {
		return nil, &AccessError{Status: InvalidRequest}
	}
	if r.epoch != s.epoch {
		return nil, &AccessError{Status: Invalidated}
	}
	if _, active := s.active[r]; !active {
		return nil, &AccessError{Status: r.status}
	}
	return r, nil
}

func (s *Session) pending(ticket Review, directory bool) (*review, error) {
	r, err := s.lookup(ticket)
	if err != nil {
		return nil, err
	}
	if r.status != Pending || (r.dir != nil) != directory {
		return nil, &AccessError{Status: InvalidRequest}
	}
	return r, nil
}

func (s *Session) guardFailure(r *review, cause error) error {
	outcome := guardAccessError(cause)
	if outcome.Status == ResourceExcluded || outcome.Status == BudgetExhausted {
		return outcome
	}
	return guardAccessError(errors.Join(cause, s.retire(r, Invalidated)))
}

func guardAccessError(cause error) *AccessError {
	status := GuardRejected
	var access *AccessError
	switch {
	case errors.Is(cause, errLookupUnverified):
		status = LookupUnverified
	case errors.Is(cause, errAliasChanged):
		status = AliasChanged
	case errors.Is(cause, errAliasUnverified):
		status = AliasUnverified
	case errors.As(cause, &access) && (access.Status == ResourceExcluded || access.Status == BudgetExhausted):
		status = access.Status
	}
	return &AccessError{Status: status, cause: cause}
}

func (s *Session) retire(r *review, reason Status) error {
	delete(s.active, r)
	r.status = reason
	r.req = FileRequest{}
	var err error
	directory := r.dir != nil
	if directory {
		err = r.dir.close()
		r.dir = nil
	} else {
		err = r.file.Close()
		r.file = nil
	}
	root := r == s.root
	if root {
		s.root = nil
	}
	if !root && !directory {
		return err
	}
	for candidate := range s.active {
		if root || candidate.req.Directory.entry == r {
			err = errors.Join(err, s.retire(candidate, reason))
		}
	}
	return err
}

func (s *Session) reset(reason Status) error {
	var err error
	for r := range s.active {
		err = errors.Join(err, s.retire(r, reason))
	}
	s.active = nil
	s.budget = nil
	err = errors.Join(err, s.exclusions.clear())
	if err != nil {
		return &AccessError{Status: reason, cause: err}
	}
	return nil
}
