package config

import (
	"bytes"
	"strings"
)

// resourcePathArity identifies directives whose arguments can name resources.
// A negative count denotes a list of paths.
func resourcePathArity(keyword string) int {
	switch keyword {
	case "userknownhostsfile", "globalknownhostsfile":
		return -1
	case "identityfile", "certificatefile", "revokedhostkeys", "identityagent",
		"pkcs11provider", "securitykeyprovider", "xauthlocation", "controlpath",
		"proxycommand", "localcommand", "remotecommand", "knownhostscommand":
		return 1
	}
	return 0
}

func nativePathDirective(keyword string) bool {
	return keyword == "include" || resourcePathArity(keyword) != 0
}

// VisitResourceReferences finds literal operand candidates in an admitted
// source, including declarations below an earlier Include. This preflight
// examines only resource keywords and never creates directive records.
func VisitResourceReferences(content []byte, visit func(string)) {
	for len(content) > 0 {
		line, rest := takeLine(content)
		content = rest
		if len(line) > MaxLineBytes {
			continue
		}
		line = bytes.TrimLeft(line, " \t")
		end := bytes.IndexAny(line, " \t=#")
		if end < 1 || end > 40 {
			continue
		}
		keyword := strings.ToLower(string(line[:end]))
		arity := resourcePathArity(keyword)
		if arity == 0 {
			continue
		}
		var record Record
		lexLine(&record, line)
		args := record.Arguments
		// For commands, only a literal executable operand is applicable.
		if arity > 0 {
			args = args[:min(arity, len(args))]
		}
		for _, argument := range args {
			visit(argument)
		}
	}
}
