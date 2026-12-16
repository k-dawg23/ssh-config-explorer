package guarded

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

const withheld = "SYNTHETIC-WITHHELD-CONTENT"

type observedReader struct {
	source   *strings.Reader
	requests []int
	read     int
}

func (r *observedReader) Read(p []byte) (int, error) {
	r.requests = append(r.requests, len(p))
	n, err := r.source.Read(p)
	r.read += n
	return n, err
}

func TestContentClassificationReadSequence(t *testing.T) {
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + withheld + "\n"
	preamble := strings.Repeat("# synthetic preamble\n", 300)
	configPrefix := "Host synthetic\n" + preamble
	cases := []struct {
		name, content string
		include       bool
		status        Status
		prefixOnly    bool
	}{
		{"root configuration", "Host synthetic\n", false, "", false},
		{"extensionless include", "Host synthetic\nPort 42\n", true, "", false},
		{"empty include", "", true, "", false},
		{"comment-only include", preamble, true, "", false},
		{"comment preamble", preamble + "Host synthetic\n", true, "", false},
		{"unknown after preamble", preamble + "synthetic prose\n", true, AmbiguousContent, false},
		{"unknown before boundary", "synthetic prose\n" + preamble + "Host synthetic\n", true, AmbiguousContent, true},
		{"unknown root", "synthetic prose\n", false, AmbiguousContent, false},
		{"unknown retained", "FutureDirective synthetic\nHost synthetic\n", true, "", false},
		{"damaged retained", "User \"unterminated\nHost synthetic\n", false, "", false},
		{"disguised key", key + preamble, true, ProhibitedContent, true},
		{"PuTTY key", "PuTTY-User-Key-File-3: ssh-ed25519\n" + preamble, false, ProhibitedContent, true},
		{"SSH2 key", "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n" + preamble, true, ProhibitedContent, true},
		{"late key", configPrefix + "# " + key, true, ProhibitedContent, false},
		{"cross-boundary marker", "Host synthetic\n#" + strings.Repeat("x", MaxPrefix-20) + key, true, ProhibitedContent, false},
		{"binary", "Host synthetic\n\x00" + preamble, true, ProhibitedContent, true},
		{"late binary", configPrefix + "\x00", true, ProhibitedContent, false},
		{"invalid UTF-8", "Host synthetic\n\xff", false, ProhibitedContent, false},
		{"invalid CR", "Host synthetic\rUser synthetic\n", false, ProhibitedContent, false},
		{"BOM", "\ufeffHost synthetic\n", false, ProhibitedContent, false},
		{"partial UTF-8 at boundary", "#" + strings.Repeat("x", MaxPrefix-2) + "é\r\nHost synthetic\n", true, "", false},
		{"partial CRLF at boundary", "#" + strings.Repeat("x", MaxPrefix-2) + "\r\nHost synthetic\n", true, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := new(loadBudget)
			reader := &observedReader{source: strings.NewReader(tc.content)}
			got, err := readCandidate(reader, len(tc.content), tc.include, b)
			if tc.status == "" {
				if err != nil || string(got) != tc.content {
					t.Fatalf("configuration not admitted, %d bytes: %v", len(got), err)
				}
			} else {
				statusIs(t, err, tc.status)
				if len(got) != 0 || strings.Contains(err.Error(), withheld) {
					t.Fatal("rejected source escaped the content gate")
				}
			}
			prefixSize := min(len(tc.content), MaxPrefix)
			var want []int
			if prefixSize > 0 {
				want = append(want, prefixSize)
			}
			if len(tc.content) > MaxPrefix && !tc.prefixOnly {
				want = append(want, len(tc.content)-MaxPrefix)
			}
			if !reflect.DeepEqual(reader.requests, want) || b.used[InputBytes] != reader.read {
				t.Fatalf("reads %v, want %v. Metered %d, read %d", reader.requests, want, b.used[InputBytes], reader.read)
			}
		})
	}
}

func TestContentReadBudgets(t *testing.T) {
	atLimit := "Host synthetic\n" + strings.Repeat("#\n", config.MaxFileBytes/2)
	atLimit = atLimit[:config.MaxFileBytes]
	for _, size := range []int{config.MaxFileBytes, config.MaxFileBytes + 1} {
		b := new(loadBudget)
		reader := &observedReader{source: strings.NewReader(atLimit)}
		got, err := readCandidate(reader, size, false, b)
		if size == config.MaxFileBytes {
			if err != nil || len(got) != size || reader.read != size || b.used[InputBytes] != size {
				t.Fatalf("exact file limit: %v, %d output and %d read", err, len(got), reader.read)
			}
		} else {
			statusIs(t, err, FileTooLarge)
			if got != nil || reader.read != 0 {
				t.Fatal("oversize file was read")
			}
		}
	}
	for _, remaining := range []int{MaxPrefix - 1, MaxPrefix, MaxPrefix + 1} {
		content := atLimit[:MaxPrefix+1]
		b := new(loadBudget)
		b.used[InputBytes] = MaxInputBytes - remaining
		reader := &observedReader{source: strings.NewReader(content)}
		got, err := readCandidate(reader, len(content), true, b)
		switch remaining {
		case MaxPrefix - 1:
			statusIs(t, err, BudgetExhausted)
			if got != nil || reader.read != 0 {
				t.Fatal("over-budget prefix was read")
			}
		case MaxPrefix:
			statusIs(t, err, BudgetExhausted)
			if got != nil || reader.read != MaxPrefix || b.used[InputBytes] != MaxInputBytes {
				t.Fatal("incorrect suffix refusal or prefix accounting")
			}
		default:
			if err != nil || len(got) != len(content) || b.used[InputBytes] != MaxInputBytes {
				t.Fatalf("exact aggregate limit: %v, read %d", err, reader.read)
			}
		}
	}
	t.Run("partial read is still charged", func(t *testing.T) {
		b := new(loadBudget)
		actual := atLimit[:MaxPrefix+10]
		reader := &observedReader{source: strings.NewReader(actual)}
		got, err := readCandidate(reader, len(actual)+10, false, b)
		if got != nil || !errors.Is(err, io.ErrUnexpectedEOF) || b.used[InputBytes] != len(actual) {
			t.Fatalf("truncated I/O: %d bytes, %v, budget %d", len(got), err, b.used[InputBytes])
		}
	})
}

type candidateReaderFunc func([]byte) (int, error)

func (read candidateReaderFunc) Read(p []byte) (int, error) { return read(p) }

func TestContentReadFailuresWithBytes(t *testing.T) {
	content := strings.Repeat("Host synthetic\n", MaxPrefix)
	fault := errors.New("synthetic read failure")
	for _, tc := range []struct {
		name       string
		read, size int
	}{
		{"full prefix", MaxPrefix, MaxPrefix + 1},
		{"full remainder", MaxPrefix + 1, MaxPrefix + 1},
		{"failed syscall after partial remainder", MaxPrefix + 1, MaxPrefix + 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := strings.NewReader(content[:tc.read])
			reader := candidateReaderFunc(func(p []byte) (int, error) {
				n, _ := source.Read(p)
				if n == 0 {
					return -1, fault
				}
				if n == len(p) && source.Len() == 0 {
					return n, fault
				}
				return n, nil
			})
			b := new(loadBudget)
			got, err := readCandidate(reader, tc.size, true, b)
			if got != nil || !errors.Is(err, fault) || b.used[InputBytes] != tc.read {
				t.Fatalf("read failure: %d bytes released, error %v, %d bytes charged", len(got), err, b.used[InputBytes])
			}
		})
	}
}

func TestClassifiedWalkExcludesSSHResources(t *testing.T) {
	d, _, root, req, ssh := discoveryFixture(t)
	key := filepath.Join(ssh, "extensionless-resource")
	writeFixture(t, key, "Host "+withheld+"\n")
	writeFixture(t, filepath.Join(ssh, "id_synthetic"), "Host "+withheld+"\n")
	child := filepath.Join(ssh, "valid-child")
	writeFixture(t, child, "User fixture\n")
	for _, name := range []string{"id_synthetic", "known_hosts", "sample.krl", "provider.dll"} {
		path := filepath.Join(ssh, name)
		_, err := d.session.ReviewFile(FileRequest{Path: path, Origin: originFor(req.Path, 1)})
		statusIs(t, err, GuardRejected)
	}
	// The referenced path is a valid configuration look-alike with an
	// existing approval. The later directive is known before following Include.
	keyArg := filepath.ToSlash(key)
	if runtime.GOOS == "windows" {
		keyArg = strings.ToUpper(keyArg)
	}
	input := "Include extensionless-resource id_synthetic valid-child\nIdentityFile \"" + keyArg + "\"\n"
	writeFixture(t, req.Path, input)
	files := make(map[FileRequest]Review)
	for _, path := range []string{key, child} {
		r := FileRequest{Path: path, Origin: originFor(req.Path, 1)}
		ticket := prepareInclude(t, d.session, r)
		if err := d.session.ApproveBatch(ticket); err != nil {
			t.Fatal(err)
		}
		files[r] = ticket
	}
	got := d.walkClassified(root, req, nil, files)
	if !got.Incomplete || !walkHas(got, "include_resource_excluded") ||
		len(got.Occurrences) != 2 || len(got.Directives) != 3 || got.Occurrences[1].Source.ID != config.SourceID(child) ||
		d.budget.used[InputBytes] != len(input)+len("User fixture\n") || d.budget.used[FileAttempts] != 4 {
		t.Fatalf("resource exclusion or budget: %+v, %v", got.Diagnostics, d.budget.used)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), withheld) {
		t.Fatal("excluded bytes reached the walk output")
	}
	_, err := d.session.SelectRoot(filepath.Join(ssh, "id_synthetic"))
	statusIs(t, err, GuardRejected)
}

func TestClassifiedWalkRetainsNestedResourceExclusions(t *testing.T) {
	d, _, root, req, ssh := discoveryFixture(t)
	child := filepath.Join(ssh, "child")
	resource := filepath.Join(ssh, "resource")
	rootContent := "Include child child resource\n"
	childContent := "Include resource\nCertificateFile ./resource\n"
	writeFixture(t, req.Path, rootContent)
	writeFixture(t, child, childContent)
	writeFixture(t, resource, "Host "+withheld+"\n")
	files := make(map[FileRequest]Review)
	for _, request := range []FileRequest{
		{Path: child, Origin: originFor(req.Path, 1)},
		{Path: resource, Origin: originFor(req.Path, 1)},
		{Path: resource, Origin: originFor(child, 1)},
	} {
		files[request] = prepareInclude(t, d.session, request)
		approveOne(t, d.session, files[request])
	}
	got := d.walkClassified(root, req, nil, files)
	exclusions := 0
	for _, diagnostic := range got.Diagnostics {
		if diagnostic.Code == "include_resource_excluded" {
			exclusions++
		}
	}
	if !got.Incomplete || exclusions != 3 || len(got.Occurrences) != 3 ||
		d.budget.used[FileAttempts] != 6 || d.budget.used[InputBytes] != len(rootContent)+2*len(childContent) {
		t.Fatalf("nested exclusions: %d visits, %+v, %v", len(got.Occurrences), got.Diagnostics, d.budget.used)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), withheld) {
		t.Fatal("excluded bytes reached the walk output")
	}
}

func TestClassifiedWalkRequiresCurrentContentDecision(t *testing.T) {
	d, _, root, req, ssh := discoveryFixture(t)
	input := "Include one two three four\n"
	writeFixture(t, req.Path, input)
	grant := grantDirectory(t, d.session, ssh)
	grants := map[string]Review{ssh: grant}
	files := make(map[FileRequest]Review)
	for _, name := range []string{"one", "two", "three", "four"} {
		path := filepath.Join(ssh, name)
		writeFixture(t, path, "Host "+withheld+"\n")
		r := FileRequest{Path: path, Origin: originFor(req.Path, 1), Directory: grant}
		switch name {
		case "one":
			continue
		case "two":
			files[r] = prepareInclude(t, d.session, r)
		case "three":
			ticket := prepareInclude(t, d.session, r)
			approveOne(t, d.session, ticket)
			if err := d.session.Revoke(ticket, Expired); err != nil {
				t.Fatal(err)
			}
			files[r] = ticket
		case "four":
			ticket := prepareInclude(t, d.session, r)
			approveOne(t, d.session, ticket)
			if err := os.Rename(path, path+"-previous"); err != nil {
				t.Fatal(err)
			}
			writeFixture(t, path, "Host "+withheld+"\n")
			files[r] = ticket
		}
	}
	got := d.walkClassified(root, req, grants, files)
	if !got.Incomplete || len(got.Occurrences) != 1 || len(got.Directives) != 1 ||
		!walkHas(got, "include_file_consent") || !walkHas(got, string(Pending)) ||
		!walkHas(got, string(Expired)) || !walkHas(got, string(GuardRejected)) ||
		d.budget.used[InputBytes] != len(input) || d.budget.used[FileAttempts] != 5 ||
		strings.Contains(fmt.Sprintf("%+v", got), withheld) {
		t.Fatalf("unexpected approval or accounting: %+v, %v", got.Diagnostics, d.budget.used)
	}
}

func TestClassifiedWalkRepeatedIncludes(t *testing.T) {
	t.Run("aggregate bytes", func(t *testing.T) {
		d, _, root, req, ssh := discoveryFixture(t)
		input := strings.Repeat("Include repeated\n", 11) + "User unreachable\n"
		writeFixture(t, req.Path, input)
		child := filepath.Join(ssh, "repeated")
		content := "Host repeated\n" + strings.Repeat("#\n", config.MaxFileBytes/2)
		content = content[:config.MaxFileBytes]
		writeFixture(t, child, content)
		files := make(map[FileRequest]Review)
		for line := 1; line <= 11; line++ {
			r := FileRequest{Path: child, Origin: originFor(req.Path, line)}
			files[r] = prepareInclude(t, d.session, r)
			approveOne(t, d.session, files[r])
		}
		got := d.walkClassified(root, req, nil, files)
		if !got.Incomplete || !walkHas(got, string(BudgetExhausted)) || len(got.Occurrences) != 10 ||
			d.budget.used[InputBytes] != len(input)+9*config.MaxFileBytes+MaxPrefix ||
			d.budget.used[FileAttempts] != 11 {
			t.Fatalf("repeat accounting: %d visits, %+v, %v", len(got.Occurrences), got.Diagnostics, d.budget.used)
		}
	})
	t.Run("file operations", func(t *testing.T) {
		d, _, root, req, ssh := discoveryFixture(t)
		input := "Include" + strings.Repeat(" repeated", MaxFileAttempts) + "\nUser unreachable\n"
		writeFixture(t, req.Path, input)
		child := filepath.Join(ssh, "repeated")
		writeFixture(t, child, "User repeated\n")
		r := FileRequest{Path: child, Origin: originFor(req.Path, 1)}
		ticket := prepareInclude(t, d.session, r)
		approveOne(t, d.session, ticket)
		got := d.walkClassified(root, req, nil, map[FileRequest]Review{r: ticket})
		if !got.Incomplete || !walkHas(got, "include_budget_exhausted") || len(got.Occurrences) != MaxFileAttempts ||
			d.budget.used[FileAttempts] != MaxFileAttempts || len(got.Directives) != MaxFileAttempts {
			t.Fatalf("repeat operation limit: %d visits, %+v, %v", len(got.Occurrences), got.Diagnostics, d.budget.used)
		}
	})
}

func TestClassifiedWalkRejectsWholeSource(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("marker-beyond-prefix-%t", late), func(t *testing.T) {
			d, _, root, req, ssh := discoveryFixture(t)
			input := "Include disguised\nUser synthetic\n"
			writeFixture(t, req.Path, input)
			child := filepath.Join(ssh, "disguised")
			preamble := strings.Repeat("# padding\n", MaxPrefix)
			key := "-----BEGIN PRIVATE KEY-----\n" + withheld + "\n"
			body := key + preamble
			read := MaxPrefix
			if late {
				body = "Host " + withheld + "\n" + preamble + key
				read = len(body)
			}
			writeFixture(t, child, body)
			r := FileRequest{Path: child, Origin: originFor(req.Path, 1)}
			ticket := prepareInclude(t, d.session, r)
			approveOne(t, d.session, ticket)
			got := d.walkClassified(root, req, nil, map[FileRequest]Review{r: ticket})
			if !got.Incomplete || !walkHas(got, string(ProhibitedContent)) ||
				len(got.Occurrences) != 1 || len(got.Directives) != 2 || d.budget.used[InputBytes] != len(input)+read ||
				strings.Contains(fmt.Sprintf("%+v", got), withheld) {
				t.Fatalf("rejected file escaped or charged incorrectly: %+v, %v", got.Diagnostics, d.budget.used)
			}
		})
	}
}

func TestClassifiedRootUsesBoundedNativeAdmission(t *testing.T) {
	s, ticket, req := newSession(t)
	accounting := new(discoveryAccounting)
	d := s.NewDiscovery(accounting)
	writeFixture(t, req.Path, "Host synthetic\n")
	got := d.walkClassified(ticket, req, nil, nil)
	if !got.Incomplete || !walkHas(got, string(Pending)) || d.budget.used[InputBytes] != 0 {
		t.Fatalf("pending root was read: %+v", got.Diagnostics)
	}
	approveOne(t, s, ticket)

	line := "#" + strings.Repeat("x", config.MaxLineBytes-1)
	exact := "Host synthetic\r\n" + line + "\r\nUser valid\n"
	writeFixture(t, req.Path, exact)
	d = refreshFixture(t, d, accounting)
	got = d.walkClassified(ticket, req, nil, nil)
	if got.Incomplete || len(got.Directives) != 2 || d.budget.used[InputBytes] != len(exact) {
		t.Fatalf("exact physical line limit: %+v", got.Diagnostics)
	}
	over := "Host synthetic\r\n" + line + "x\r\nUser unreachable\n"
	writeFixture(t, req.Path, over)
	d = refreshFixture(t, d, accounting)
	got = d.walkClassified(ticket, req, nil, nil)
	if !got.Incomplete || !walkHas(got, "line_too_large") || len(got.Directives) != 1 ||
		d.budget.used[InputBytes] != len(over) {
		t.Fatalf("physical line overflow: %+v", got.Diagnostics)
	}
	writeFixture(t, req.Path, strings.Repeat("x", config.MaxFileBytes+1))
	d = refreshFixture(t, d, accounting)
	got = d.walkClassified(ticket, req, nil, nil)
	if !got.Incomplete || !walkHas(got, string(FileTooLarge)) || len(got.Occurrences) != 0 ||
		d.budget.used[InputBytes] != 0 {
		t.Fatalf("oversize root reached downstream: %+v", got.Diagnostics)
	}
}

func TestReferencedResourcesExcludedFromGlobAndLiteralDiscovery(t *testing.T) {
	d, _, _, req, ssh := discoveryFixture(t)
	name := "sensitive-fixture"
	target := filepath.Join(ssh, name)
	writeFixture(t, target, "Host "+withheld+"\n")
	origin := originFor(req.Path, 1)
	excluded := new(sensitivePaths)
	excluded.addReferenceFrom("~/"+filepath.ToSlash(filepath.Join(".ssh", name)), d.home, "", "", "", nil)
	grants := map[string]Review{ssh: grantDirectory(t, d.session, ssh)}
	for _, pattern := range []string{name, "sensitive-*"} {
		got := d.discoverWithExclusions(pattern, origin, grants, true, excluded)
		if !got.Incomplete || !expansionHas(got, "include_resource_excluded") ||
			len(got.Candidates) != 0 || d.budget.used[InputBytes] != 0 {
			t.Fatalf("sensitive candidate escaped discovery: %+v", got)
		}
	}
}

func TestClassifiedDirectiveBudgetFollowsIncludeOrder(t *testing.T) {
	d, _, root, req, ssh := discoveryFixture(t)
	writeFixture(t, req.Path, "Include directives\nUser unreachable\n")
	child := filepath.Join(ssh, "directives")
	writeFixture(t, child, strings.Repeat("User valid\n", config.MaxRecords-2)+"User \"unterminated\n")
	r := FileRequest{Path: child, Origin: originFor(req.Path, 1)}
	ticket := prepareInclude(t, d.session, r)
	approveOne(t, d.session, ticket)
	got := d.walkClassified(root, req, nil, map[FileRequest]Review{r: ticket})
	if !got.Incomplete || !walkHas(got, "directive_limit") || !walkHas(got, "unterminated_quote") ||
		len(got.Directives) != config.MaxRecords {
		t.Fatalf("global directive budget was not enforced: %d directives, %+v", len(got.Directives), got.Diagnostics)
	}
	last := got.Directives[len(got.Directives)-1]
	if !last.Record.Malformed || last.Record.Location.Source != config.SourceID(child) ||
		got.Diagnostics[len(got.Diagnostics)-1].Location != originFor(req.Path, 2) {
		t.Fatalf("wrong cutoff after Include: %+v, %+v", last, got.Diagnostics)
	}
}

func refreshFixture(t *testing.T, d *Discovery, accounting Accounting) *Discovery {
	t.Helper()
	refresh, err := d.session.NewRefresh(accounting)
	if err != nil {
		t.Fatal(err)
	}
	refresh.home, refresh.homeIssue = d.home, d.homeIssue
	return refresh
}
