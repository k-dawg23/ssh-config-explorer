package guarded

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/k-dawg23/ssh-config-explorer/internal/config"
)

var privateKeyMarker = regexp.MustCompile(`(?i)----+(?:begin|end)[ \t]+[^\r\n]{0,64}private[ \t]+key|----+[ \t]*(?:begin|end) ssh2 (?:encrypted )?private key|putty-user-key-file-[0-9]+:|openssh-key-v1\x00`)

// The classifier recognises vocabulary independently of the lexer and stops
// at the first positive signal. The lexer retains unknown and malformed lines
// once the complete file has passed the content checks.
func recognisedDirective(line []byte) bool {
	end := bytes.IndexAny(line, " \t=#")
	if end < 1 || end > 40 {
		return false
	}
	arg := bytes.TrimLeft(line[end:], " \t")
	if len(arg) > 0 && arg[0] == '=' {
		arg = bytes.TrimLeft(arg[1:], " \t")
	}
	if len(arg) == 0 || arg[0] == '#' || arg[0] == '=' {
		return false
	}
	switch strings.ToLower(string(line[:end])) {
	case "host", "match", "include", "hostname", "user", "port",
		"identityfile", "identitiesonly", "certificatefile", "identityagent",
		"proxyjump", "proxycommand", "localcommand", "remotecommand",
		"forwardagent", "serveraliveinterval", "serveralivecountmax", "connecttimeout",
		"stricthostkeychecking", "userknownhostsfile", "globalknownhostsfile",
		"knownhostscommand", "localforward", "remoteforward", "dynamicforward",
		"revokedhostkeys", "pkcs11provider", "securitykeyprovider", "xauthlocation",
		"controlpath", "controlmaster", "controlpersist", "forwardx11",
		"forwardx11trusted", "canonicalizehostname", "canonicaldomains",
		"addkeystoagent", "addressfamily", "batchmode", "bindaddress", "bindinterface",
		"checkhostip", "ciphers", "compression", "connectionattempts", "exitonforwardfailure",
		"hostkeyalgorithms", "hostkeyalias", "ipqos", "kbdinteractiveauthentication",
		"kexalgorithms", "loglevel", "macs", "numberofpasswordprompts", "passwordauthentication",
		"permitlocalcommand", "preferredauthentications", "pubkeyacceptedalgorithms",
		"pubkeyauthentication", "requesttty", "sendenv", "setenv", "sessiontype",
		"stdinnull", "tcpkeepalive", "updatehostkeys", "verifyhostkeydns", "visualhostkey":
		return true
	}
	return false
}

func configurationSignals(content []byte) (directive, nonComment bool) {
	for len(content) > 0 {
		line, rest, _ := bytes.Cut(content, []byte{'\n'})
		content = rest
		line = bytes.Trim(line, " \t\r")
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		nonComment = true
		if recognisedDirective(line) {
			return true, true
		}
	}
	return false, nonComment
}

func permittedText(content []byte, partial bool) bool {
	if privateKeyMarker.Match(content) {
		return false
	}
	for len(content) > 0 {
		r, n := utf8.DecodeRune(content)
		if r == utf8.RuneError && n == 1 {
			return partial && !utf8.FullRune(content)
		}
		content = content[n:]
		if r == '\r' {
			if len(content) == 0 && partial {
				return true
			}
			if len(content) == 0 || content[0] != '\n' {
				return false
			}
		} else if r == '\ufeff' || (unicode.IsControl(r) && r != '\t' && r != '\n') {
			return false
		}
	}
	return true
}

// readCandidate is the bounded byte gate. The reader is already open on the
// approved object and size comes from its native snapshot. A matching snapshot
// after the operation is required before any accepted bytes can be returned.
func readCandidate(reader io.Reader, size int, include bool, budget *loadBudget) ([]byte, error) {
	if size < 0 || size > config.MaxFileBytes {
		return nil, &AccessError{Status: FileTooLarge}
	}
	prefix := make([]byte, min(size, MaxPrefix))
	defer clear(prefix)
	if err := budget.read(reader, prefix); err != nil {
		return nil, err
	}
	partial := len(prefix) < size
	if !permittedText(prefix, partial) {
		return nil, &AccessError{Status: ProhibitedContent}
	}
	directive, nonComment := configurationSignals(prefix)
	if include && nonComment && !directive {
		return nil, &AccessError{Status: AmbiguousContent}
	}
	if !partial {
		if nonComment && !directive {
			return nil, &AccessError{Status: AmbiguousContent}
		}
		return bytes.Clone(prefix), nil
	}

	remaining := size - len(prefix)
	// Refuse before allocating a full buffer when the entire suffix will
	// not fit. The prefix has already been accounted for.
	if remaining > budget.remaining(InputBytes) {
		budget.exhausted = true
		return nil, &AccessError{Status: BudgetExhausted}
	}
	content := make([]byte, size)
	copy(content, prefix)
	if err := budget.read(reader, content[len(prefix):]); err != nil {
		clear(content)
		return nil, err
	}
	if !permittedText(content, false) {
		clear(content)
		return nil, &AccessError{Status: ProhibitedContent}
	}
	if directive, nonComment = configurationSignals(content); nonComment && !directive {
		clear(content)
		return nil, &AccessError{Status: AmbiguousContent}
	}
	return content, nil
}

func (a *approval) readClassified(path string, include bool, excluded *sensitivePaths, budget *loadBudget) (content []byte, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if excluded.blocks(path) {
		return nil, &AccessError{Status: ResourceExcluded}
	}
	scope, err := a.verifiedParent(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := scope.close(); closeErr != nil {
			clear(content)
			content, err = nil, errors.Join(err, closeErr)
		}
	}()
	name := filepath.Base(path)
	pin, id, err := scope.openFile(name, false, identity{})
	if err != nil {
		return nil, err
	}
	if id != a.file {
		return nil, errors.Join(ErrDenied, pin.close())
	}
	if err := excluded.checkObject(id); err != nil {
		return nil, errors.Join(err, pin.close())
	}
	evidence, aliasErr := a.verifyEvidence(scope, pin, path)
	before, snapErr := pin.snapshot()
	if err := errors.Join(aliasErr, snapErr); err != nil {
		return nil, errors.Join(err, pin.close())
	}
	if before.id != a.file {
		return nil, errors.Join(ErrDenied, pin.close())
	}
	mappings, err := evidence.screen(excluded, &pin)
	if closeErr := closeCandidatePin(pin); closeErr != nil {
		return nil, errors.Join(err, closeErr)
	}
	if err != nil {
		return nil, err
	}
	if before.size > config.MaxFileBytes {
		return nil, &AccessError{Status: FileTooLarge}
	}

	if err := a.revalidateAdmission(scope, path, mappings); err != nil {
		return nil, err
	}
	handle, _, err := scope.openFile(name, true, a.file)
	if err != nil {
		return nil, err
	}
	opened, err := handle.snapshot()
	if err != nil || opened != before {
		return nil, errors.Join(ErrDenied, err, handle.close())
	}
	if _, err := a.verifyEvidence(scope, handle, path); err != nil {
		return nil, errors.Join(err, handle.close())
	}
	if err := mappings.verify(); err != nil {
		return nil, errors.Join(err, handle.close())
	}
	content, err = readCandidate(handle, int(before.size), include, budget)
	after, snapErr := handle.snapshot()
	_, aliasErr = a.verifyEvidence(scope, handle, path)
	mappingErr := mappings.verify()
	closeErr := handle.close()
	if snapErr != nil || aliasErr != nil || mappingErr != nil || closeErr != nil || after != before {
		clear(content)
		return nil, errors.Join(ErrDenied, snapErr, aliasErr, mappingErr, closeErr)
	}
	return content, err
}
