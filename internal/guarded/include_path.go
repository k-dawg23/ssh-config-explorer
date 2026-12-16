package guarded

import (
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
)

type includeComponent struct {
	name string
	glob bool
}

type includePath struct {
	base  string
	parts []includeComponent
}

// Keep the specified Go home when it agrees with the local account profile.
// Use the account spelling on agreement so an environment spelling cannot
// redirect a Windows anchor through a case-sensitive directory.
func resolveIncludeHome(configured string, lookup func() (string, error)) (string, string) {
	if !ValidPath(configured) {
		return "", ""
	}
	home, err := lookup()
	if err != nil || !ValidPath(home) {
		return "", ""
	}
	if !samePath(filepath.Clean(configured), filepath.Clean(home)) {
		return "", "include_profile_mismatch"
	}
	return filepath.Clean(home), ""
}

// interpretInclude validates the original components before joining anything.
// The profile path is a literal anchor, even when its name contains glob syntax.
func interpretInclude(home, argument string) (includePath, string) {
	arg := filepath.ToSlash(argument)
	if arg == "" {
		return includePath{}, "invalid_include"
	}
	homeRelative := strings.HasPrefix(arg, "~/")
	if homeRelative {
		arg = arg[2:]
	}
	if (!homeRelative && strings.HasPrefix(arg, "~")) ||
		(runtime.GOOS != "windows" && strings.ContainsRune(arg, '~')) ||
		strings.ContainsAny(arg, "$%{}`|&;<>()\\") || strings.ContainsFunc(arg, unicode.IsControl) {
		return includePath{}, "unsupported_include"
	}

	var out includePath
	depth := 0
	native := filepath.FromSlash(arg)
	switch {
	case !homeRelative && filepath.IsAbs(native):
		volume := filepath.VolumeName(native)
		if runtime.GOOS == "windows" && (len(volume) != 2 || volume[1] != ':') {
			return includePath{}, "unsupported_include"
		}
		out.base = volume + string(filepath.Separator)
		arg = arg[len(volume)+1:]
	case strings.HasPrefix(arg, "/") || filepath.VolumeName(native) != "":
		return includePath{}, "unsupported_include"
	default:
		if !ValidPath(home) {
			return includePath{}, "include_profile_unavailable"
		}
		out.base = filepath.Clean(home)
		depth = strings.Count(filepath.ToSlash(out.base)[len(filepath.VolumeName(out.base)):], "/")
		if !homeRelative {
			out.base = filepath.Join(out.base, ".ssh")
			depth++
		}
	}

	parts := strings.Split(arg, "/")
	if depth+len(parts) > MaxPathDepth {
		return includePath{}, "include_path_limit"
	}
	check := out.base
	for _, part := range parts {
		if part == "" || part == "." || part == ".." ||
			(runtime.GOOS == "linux" && len(part) > 255) {
			return includePath{}, "unsupported_include"
		}
		glob := strings.ContainsAny(part, "*?[]")
		if strings.ContainsRune(part, '~') && (glob || !couldBeDOSName(part)) {
			return includePath{}, "unsupported_include"
		}
		if glob {
			// Diagnose unsupported glob syntax before checking native path characters.
			compiled, ok := simpleGlob(part)
			if !ok {
				return includePath{}, "invalid_include_pattern"
			}
			if runtime.GOOS == "windows" && (strings.ContainsAny(part, ":\"") ||
				strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ")) {
				return includePath{}, "unsupported_include"
			}
			part = compiled
			check = filepath.Join(check, "x")
		} else {
			check = filepath.Join(check, part)
		}
		out.parts = append(out.parts, includeComponent{part, glob})
	}
	if !ValidPath(check) {
		return includePath{}, "unsupported_include"
	}
	return out, ""
}

// Retain simple bracket alternatives and ranges. Translate POSIX negation for
// path.Match. Locale-dependent classes, collating symbols and escapes stay unresolved.
func simpleGlob(pattern string) (string, bool) {
	if strings.Contains(pattern, "**") {
		return "", false
	}
	var compiled strings.Builder
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case ']':
			return "", false
		case '[':
			end := strings.IndexByte(pattern[i+1:], ']')
			if end < 0 {
				return "", false
			}
			end += i + 1
			class := pattern[i+1 : end]
			compiled.WriteByte('[')
			if strings.HasPrefix(class, "!") || strings.HasPrefix(class, "^") {
				compiled.WriteByte('^')
				class = class[1:]
			}
			if class == "" || strings.ContainsAny(class, "[]") ||
				strings.ContainsFunc(class, func(r rune) bool { return r > unicode.MaxASCII }) {
				return "", false
			}
			for j := 1; j+1 < len(class); j++ {
				if class[j] == '-' && class[j-1] > class[j+1] {
					return "", false
				}
			}
			compiled.WriteString(class)
			compiled.WriteByte(']')
			i = end
		default:
			compiled.WriteByte(pattern[i])
		}
	}
	result := compiled.String()
	_, err := path.Match(result, "")
	return result, err == nil
}
