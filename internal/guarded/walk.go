package guarded

import (
	"os"
	"slices"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

// Occurrence identifies one visit, including revisits to the same native file.
// Parent is -1 for the root. InheritedScope indexes the walk's structural scopes.
type Occurrence struct {
	Source         config.Source
	Parent         int
	InheritedScope int
}

type WalkDirective struct {
	config.Directive
	Occurrence int
}

type WalkDiagnostic struct {
	config.Diagnostic
	Occurrence int
}

type IncludeExpansion struct {
	Occurrence int
	Origin     config.Location
	Argument   string
	Expansion
}

type walkIssueKind uint8

const (
	missingInput walkIssueKind = iota
	invalidSource
	incompleteRefresh
)

// walkIssue places missing input or a standalone diagnostic immediately
// before the given directive index (len(Directives) for trailing issues).
// Issues at the same index retain their encounter order.
type walkIssue struct {
	before     int
	occurrence int
	scope      int
	location   config.Location
	kind       walkIssueKind
}

// WalkResult preserves directive order and the lexical context of each
// occurrence. Scope references describe structure and leave activity unevaluated.
type WalkResult struct {
	Occurrences []Occurrence
	Scopes      []config.Scope
	Directives  []WalkDirective
	Diagnostics []WalkDiagnostic
	Includes    []IncludeExpansion
	Incomplete  bool
	Uncertain   bool
	issues      []walkIssue
}

// Walk is the production entry point. It verifies the root but cannot admit
// a source until classification is implemented.
func (d *Discovery) Walk(root Review, req FileRequest, directories map[string]Review, files map[FileRequest]Review) WalkResult {
	return d.walkSources(root, req, directories, files, nil, false)
}

func (d *Discovery) walk(root Review, req FileRequest, directories map[string]Review, files map[FileRequest]Review,
	supplied func(config.Source) config.Configuration) WalkResult {
	return d.walkSources(root, req, directories, files, supplied, false)
}

// walkClassified exercises the real admission path on approved synthetic
// files. Production Walk still stops before any data access.
func (d *Discovery) walkClassified(root Review, req FileRequest, directories map[string]Review, files map[FileRequest]Review) WalkResult {
	return d.walkSources(root, req, directories, files, nil, true)
}

func (d *Discovery) walkSources(root Review, req FileRequest, directories map[string]Review, files map[FileRequest]Review,
	supplied func(config.Source) config.Configuration, classify bool) WalkResult {
	s := d.session
	s.walkMu.Lock()
	defer s.walkMu.Unlock()

	w := includeWalk{
		discovery: d, directories: directories, files: files, supplied: supplied, classify: classify,
		result: WalkResult{Scopes: []config.Scope{{Kind: config.GlobalScope}}},
	}
	origin := config.Location{Source: config.SourceID(req.Path), Line: 1}
	if req.Origin != (config.Location{}) || req.Directory != (Review{}) {
		w.diagnostic(-1, origin, string(InvalidRequest), "The walk requires the explicitly selected root.")
		w.missing(-1, 0, origin)
		return w.result
	}
	s.mu.Lock()
	err := d.current()
	revision := s.revocations
	if err == nil {
		if s.exclusions.full || d.budget.directives >= config.MaxRecords ||
			!d.budget.reserve(FileAttempts, d.accounting) {
			err = &AccessError{Status: BudgetExhausted}
		}
	}
	s.mu.Unlock()
	if err != nil {
		w.fileDiagnostic(-1, 0, origin, err)
		return w.result
	}
	if classify {
		w.pass = new(byte)
		w.visited = make(map[config.SourceID]struct{})
		w.workDir, _ = os.Getwd()
	}
	w.visit(root, Candidate{Request: req}, -1, 0, nil)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := d.current(); err != nil || revision != s.revocations {
		if err == nil {
			err = &AccessError{Status: Invalidated}
		}
		w.result = WalkResult{Scopes: []config.Scope{{Kind: config.GlobalScope}}}
		w.fileDiagnostic(-1, 0, origin, err)
		return w.result
	}
	if classify && d.budget.refresh && w.refreshReady() {
		if err := s.exclusions.finishRefresh(w.pass, w.visited, w.result.Incomplete); err != nil {
			w.diagnostic(-1, origin, string(guardAccessError(err).Status), "The exclusion ledger refresh could not finish.")
			w.issue(-1, 0, origin, incompleteRefresh)
		}
		d.budget.refresh = false
	}
	return w.result
}

// A policy refusal can coexist with a completed rebuild. When it does, keep
// evidence from sources whose scope could have been hidden by that refusal.
func (w *includeWalk) refreshReady() bool {
	if len(w.visited) == 0 || w.stopped {
		return false
	}
	for _, diag := range w.result.Diagnostics {
		switch diag.Code {
		case string(ResourceExcluded), "include_" + string(ResourceExcluded), "include_unmatched", "unsupported_match":
		default:
			return false
		}
	}
	return true
}

const includeCycle Status = "include_cycle"

type includeWalk struct {
	discovery   *Discovery
	directories map[string]Review
	files       map[FileRequest]Review
	supplied    func(config.Source) config.Configuration
	classify    bool
	pass        *byte
	visited     map[config.SourceID]struct{}
	workDir     string
	stack       []identity
	stopped     bool
	result      WalkResult
}

func (w *includeWalk) diagnostic(occurrence int, origin config.Location, code, message string) {
	w.result.Diagnostics = append(w.result.Diagnostics, WalkDiagnostic{
		Diagnostic: config.Diagnostic{Code: code, Severity: config.Warning, Location: origin, Message: message},
		Occurrence: occurrence,
	})
	w.result.Incomplete = true
	w.result.Uncertain = true
}

func (w *includeWalk) issue(occurrence, scope int, location config.Location, kind walkIssueKind) {
	w.result.issues = append(w.result.issues, walkIssue{len(w.result.Directives), occurrence, scope, location, kind})
}

func (w *includeWalk) missing(occurrence, scope int, location config.Location) {
	w.issue(occurrence, scope, location, missingInput)
	w.result.Incomplete = true
	w.result.Uncertain = true
}

// An unread suffix may introduce a new Host boundary. Its activity is
// bounded by the occurrence's enclosing Include, rather than its last scope.
func (w *includeWalk) unreadSuffix(occurrence int, location config.Location) {
	w.missing(occurrence, 0, location)
}

func (w *includeWalk) visit(ticket Review, candidate Candidate, parent, inherited int, chain []config.Location) {
	req := candidate.Request
	origin := req.Origin
	if parent == -1 {
		origin = config.Location{Source: config.SourceID(req.Path), Line: 1}
	}
	source := config.Source{ID: config.SourceID(req.Path), IncludeChain: chain}
	if ticket == (Review{}) && parent != -1 {
		w.diagnostic(parent, origin, "include_file_consent", "Include requires an individual file decision.")
		w.missing(parent, inherited, origin)
		return
	}
	id, content, err := w.admit(ticket, candidate, source, parent != -1)
	if err != nil {
		w.fileDiagnostic(parent, inherited, origin, err)
		return
	}
	occurrence := len(w.result.Occurrences)
	w.result.Occurrences = append(w.result.Occurrences, Occurrence{source, parent, inherited})
	w.stack = append(w.stack, id)
	defer func() { w.stack = w.stack[:len(w.stack)-1] }()
	if w.classify {
		defer clear(content)
		w.visitAdmitted(content, source, occurrence, inherited)
		return
	}

	w.visitSupplied(w.supplied(source), source, occurrence, inherited)
}

func (w *includeWalk) visitSupplied(parsed config.Configuration, source config.Source, occurrence, inherited int) {
	diagnostics := slices.Clone(parsed.Diagnostics)
	slices.SortStableFunc(diagnostics, func(a, b config.Diagnostic) int {
		return a.Location.Line - b.Location.Line
	})
	if parsed.Incomplete && !slices.ContainsFunc(diagnostics, func(d config.Diagnostic) bool {
		return sourceTruncated(d.Code)
	}) {
		// The supplied result gives no location for its omitted input.
		w.unreadSuffix(occurrence, config.Location{Source: source.ID, Line: 1})
	}
	scopes := []int{inherited}
	for _, directive := range parsed.Directives {
		if w.stopped {
			w.unreadSuffix(occurrence, directive.Record.Location)
			return
		}
		for len(diagnostics) > 0 && diagnostics[0].Location.Line < directive.Record.Location.Line {
			w.sourceDiagnostic(occurrence, diagnostics[0], false)
			diagnostics = diagnostics[1:]
		}
		if w.discovery.budget.directives == config.MaxRecords {
			w.diagnostic(occurrence, directive.Record.Location, "directive_limit", "The load's directive record limit is exhausted.")
			w.unreadSuffix(occurrence, directive.Record.Location)
			w.stopAtDirectiveLimit()
			return
		}
		for len(diagnostics) > 0 && diagnostics[0].Location.Line == directive.Record.Location.Line {
			w.sourceDiagnostic(occurrence, diagnostics[0], true)
			diagnostics = diagnostics[1:]
		}
		if directive.Scope >= len(scopes) {
			scopes = append(scopes, len(w.result.Scopes))
			w.result.Scopes = append(w.result.Scopes, parsed.Scopes[directive.Scope])
		}
		directive.Scope = scopes[directive.Scope]
		w.publishDirective(directive, source, occurrence)
	}
	for _, diag := range diagnostics {
		if w.stopped {
			w.unreadSuffix(occurrence, diag.Location)
			return
		}
		w.sourceDiagnostic(occurrence, diag, false)
	}
	w.result.Uncertain = w.result.Uncertain || parsed.Uncertain
}

func sourceTruncated(code string) bool {
	switch code {
	case "record_limit", "line_too_large", "file_too_large", "provenance_limit":
		return true
	}
	return false
}

func (w *includeWalk) sourceDiagnostic(occurrence int, diag config.Diagnostic, hasDirective bool) {
	if diag.Code == "record_limit" {
		w.diagnostic(occurrence, diag.Location, "directive_limit", "The load's directive record limit is exhausted.")
		w.stopAtDirectiveLimit()
	} else {
		w.result.Diagnostics = append(w.result.Diagnostics, WalkDiagnostic{diag, occurrence})
		w.result.Uncertain = true
	}
	if sourceTruncated(diag.Code) {
		w.unreadSuffix(occurrence, diag.Location)
	} else if !hasDirective {
		w.issue(occurrence, 0, diag.Location, invalidSource)
	}
}

func (w *includeWalk) admit(ticket Review, candidate Candidate, source config.Source, include bool) (identity, []byte, error) {
	d := w.discovery
	s := d.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := d.current(); err != nil {
		return identity{}, nil, err
	}
	var id identity
	var content []byte
	err := s.fileDecision(ticket, candidate.Request, nil, true, func(file *approval, path string) error {
		id = file.file
		if candidate.id != (identity{}) && candidate.id != id {
			return &AccessError{Status: Invalidated}
		}
		for _, ancestor := range w.stack {
			if ancestor == id {
				return &AccessError{Status: includeCycle}
			}
		}
		if w.classify {
			data, err := file.readClassified(path, include, &s.exclusions, d.budget)
			if err != nil {
				return err
			}
			if err := s.exclusions.collect(data, source, d.home, w.workDir, w.pass); err != nil {
				clear(data)
				return err
			}
			w.visited[source.ID] = struct{}{}
			content = data
			return nil
		}
		if w.supplied == nil {
			return &AccessError{Status: ClassificationUnavailable}
		}
		return nil
	})
	return id, content, err
}

func (w *includeWalk) fileDiagnostic(parent, scope int, origin config.Location, err error) {
	status := GuardRejected
	if access, ok := err.(*AccessError); ok {
		status = access.Status
	}
	message := "Configuration source is unresolved under the current file decision."
	switch status {
	case includeCycle:
		message = "Include returns to a file already on the active ancestry."
	case LookupUnverified:
		message = lookupUnverifiedMessage
	case AliasUnverified, AliasChanged:
		message = aliasMessage(status)
	case BudgetExhausted:
		message = "The load's processing budget or exclusion ledger capacity is exhausted."
	case ResourceExcluded:
		message = "The path is excluded by the SSH resource policy."
	case ProhibitedContent:
		message = "Configuration source contains prohibited content."
	case AmbiguousContent:
		message = "Configuration source could not be identified as configuration text."
	case FileTooLarge:
		message = "Configuration source exceeds the 1 MiB limit."
	}
	w.diagnostic(parent, origin, string(status), message)
	w.missing(parent, scope, origin)
	w.stopped = status == BudgetExhausted || status == Closed || status == Cancelled
}

func (w *includeWalk) stopAtDirectiveLimit() {
	d := w.discovery
	d.session.mu.Lock()
	d.budget.exhausted = true
	d.session.mu.Unlock()
	w.stopped = true
}

func (w *includeWalk) visitAdmitted(content []byte, source config.Source, occurrence, scope int) {
	unread := config.Visit(source, content, func() bool {
		return w.discovery.budget.directives < config.MaxRecords
	}, func(directive *config.Directive, declared *config.Scope, diagnostics []config.Diagnostic, _ bool) bool {
		for _, diag := range diagnostics {
			w.sourceDiagnostic(occurrence, diag, directive != nil)
		}
		if declared != nil {
			scope = len(w.result.Scopes)
			w.result.Scopes = append(w.result.Scopes, *declared)
		}
		if directive != nil {
			directive.Scope = scope
			w.publishDirective(*directive, source, occurrence)
		}
		return !w.stopped
	})
	if unread != (config.Location{}) {
		w.unreadSuffix(occurrence, unread)
	}
}

func (w *includeWalk) publishDirective(directive config.Directive, source config.Source, occurrence int) {
	if directive.Record.Malformed || w.result.Scopes[directive.Scope].Kind == config.MatchScope {
		w.result.Uncertain = true
	}
	w.discovery.budget.directives++
	w.result.Directives = append(w.result.Directives, WalkDirective{directive, occurrence})
	if directive.Include {
		w.include(occurrence, source, directive)
	}
}

func (w *includeWalk) include(occurrence int, source config.Source, directive config.Directive) {
	origin := directive.Record.Location
	if directive.Record.Malformed {
		w.diagnostic(occurrence, origin, "include_malformed", "Malformed Include could conceal configuration directives.")
		w.missing(occurrence, directive.Scope, origin)
		return
	}
	if len(source.IncludeChain) >= config.MaxIncludeDepth {
		w.diagnostic(occurrence, origin, "include_depth_limit", "Include exceeds the 16-edge ancestry limit.")
		w.missing(occurrence, directive.Scope, origin)
		return
	}
	chain := append(append([]config.Location(nil), source.IncludeChain...), origin)
	for i, argument := range directive.Record.Arguments {
		// The classified verification walk keeps the production Windows
		// wildcard gate. Its listings, where allowed, corroborate aliases.
		expansion := w.discovery.discoverWithPolicy(argument, origin, w.directories, w.supplied != nil, w.classify, nil)
		w.result.Includes = append(w.result.Includes, IncludeExpansion{occurrence, origin, argument, expansion})
		for _, diag := range expansion.Diagnostics {
			w.result.Diagnostics = append(w.result.Diagnostics, WalkDiagnostic{diag, occurrence})
		}
		if expansion.Incomplete || expansion.stopped {
			// Discovery sorts admitted candidates but cannot place skipped
			// entries among them. They may precede any candidate of this argument.
			w.missing(occurrence, directive.Scope, origin)
		}
		if expansion.stopped {
			w.stopped = true
			return
		}
		for j, candidate := range expansion.Candidates {
			w.visit(w.files[candidate.Request], candidate, occurrence, directive.Scope, chain)
			if w.stopped {
				if j+1 < len(expansion.Candidates) || i+1 < len(directive.Record.Arguments) {
					w.missing(occurrence, directive.Scope, origin)
				}
				return
			}
		}
	}
}
