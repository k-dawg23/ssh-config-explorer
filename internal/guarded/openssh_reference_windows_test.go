package guarded

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// Run only under the explicitly designated disposable Windows account with
// network and SSH agent isolation established for the reference process.
func TestWindowsOpenSSHIncludeReference(t *testing.T) {
	ssh, home := os.Getenv("M2_04B_REFERENCE_SSH"), os.Getenv("M2_04B_DISPOSABLE_PROFILE")
	if ssh == "" || home == "" {
		t.Skip("requires an isolated disposable Windows account and an absolute OpenSSH executable")
	}
	account, err := accountHome()
	configured, _ := os.UserHomeDir()
	if err != nil || !ValidPath(ssh) || !ValidPath(home) || filepath.Clean(home) != filepath.Clean(account) ||
		filepath.Clean(home) != filepath.Clean(configured) {
		t.Fatal("disposable profile must agree exactly with the token profile and Go home")
	}
	profile, err := openParent(filepath.Clean(home))
	if err != nil {
		t.Fatalf("disposable profile is outside the guarded local NTFS scope: %v", err)
	}
	t.Cleanup(func() { _ = profile.close() })
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0700); err != nil {
		t.Fatalf("require an unused .ssh path in the disposable profile: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(sshDir) })
	version, err := exec.Command(ssh, "-V").CombinedOutput()
	if err != nil {
		t.Fatalf("reference version: %v (%s)", err, version)
	}
	t.Log(strings.TrimSpace(string(version)))

	fixture := makeDir(t, t.TempDir(), "probe")
	for name, marker := range map[string]string{
		"Z.cfg": "upper", "a.cfg": "lower", "b2.cfg": "digit", ".hidden.cfg": "dot", "extensionless": "plain",
	} {
		writeFixture(t, filepath.Join(fixture, name), "SendEnv PROBE_"+marker+"\n")
	}
	root := filepath.Join(t.TempDir(), "synthetic-config")
	probe := func(t *testing.T, include string, want ...string) {
		t.Helper()
		writeFixture(t, root, "CanonicalizeHostname no\nInclude "+include+"\n")
		cmd := exec.Command(ssh, "-G", "-F", root, "-o", "IdentityFile=none", "-o", "IdentityAgent=none",
			"-o", "UserKnownHostsFile=none", "-o", "GlobalKnownHostsFile=none", "-o", "VerifyHostKeyDNS=no", "192.0.2.10")
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK=", "SSH_AGENT_PID=")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("reference probe rejected synthetic input: %v (%s)", err, out)
		}
		var got []string
		for line := range strings.SplitSeq(string(out), "\n") {
			if marker, ok := strings.CutPrefix(strings.TrimSpace(line), "sendenv PROBE_"); ok {
				got = append(got, marker)
			}
		}
		t.Logf("Include %s yielded %v", include, got)
		if !slices.Equal(got, want) {
			t.Errorf("reference differed from candidate semantics: got %v, want %v", got, want)
		}
	}
	quoted := func(path string) string { return `"` + path + `"` }
	for _, spec := range []struct {
		name     string
		patterns []string
		want     []string
	}{
		{"slash, dot exclusion, lexical order", []string{filepath.ToSlash(fixture) + "/*.cfg"}, []string{"upper", "lower", "digit"}},
		{"backslash", []string{filepath.Join(fixture, "*.cfg")}, []string{"upper", "lower", "digit"}},
		{"case-sensitive wildcard", []string{filepath.ToSlash(fixture) + "/z*.cfg"}, nil},
		{"case alias literal", []string{filepath.ToSlash(fixture) + "/z.cfg"}, []string{"upper"}},
		{"range and question", []string{filepath.ToSlash(fixture) + "/?[0-9].cfg"}, []string{"digit"}},
		{"negated bracket", []string{filepath.ToSlash(fixture) + "/[!Z].cfg"}, []string{"lower"}},
		{"explicit dot", []string{filepath.ToSlash(fixture) + "/.*.cfg"}, []string{"dot"}},
		{"extension required", []string{filepath.ToSlash(fixture) + "/*.*"}, []string{"upper", "lower", "digit"}},
		{"argument order", []string{filepath.ToSlash(fixture) + "/b*.cfg", filepath.ToSlash(fixture) + "/[Za].cfg"}, []string{"digit", "upper", "lower"}},
	} {
		t.Run(spec.name, func(t *testing.T) {
			var args []string
			for _, pattern := range spec.patterns {
				args = append(args, quoted(pattern))
			}
			probe(t, strings.Join(args, " "), spec.want...)
		})
	}

	t.Run("NTFS short name", func(t *testing.T) {
		path := filepath.Join(fixture, "longsyntheticname.cfg")
		writeFixture(t, path, "SendEnv PROBE_short\n")
		var buf [1024]uint16
		n, err := windows.GetShortPathName(windows.StringToUTF16Ptr(path), &buf[0], uint32(len(buf)))
		if err != nil || n >= uint32(len(buf)) {
			t.Fatalf("could not query short name: %v", err)
		}
		short := filepath.Base(windows.UTF16ToString(buf[:n]))
		if !strings.Contains(short, "~") {
			t.Skip("fixture volume did not generate an 8.3 alias")
		}
		probe(t, quoted(filepath.ToSlash(fixture)+"/"+strings.Replace(short, "~", "?", 1)))
	})

	t.Run("NTFS case-sensitive directory", func(t *testing.T) {
		if os.Getenv("M2_04B_CASE_SENSITIVE_DIRECTORY") != "1" {
			t.Skip("enable explicitly on a Windows fixture machine with per-directory case sensitivity")
		}
		dir := makeDir(t, t.TempDir(), "case-sensitive")
		if out, err := exec.Command("fsutil.exe", "file", "setCaseSensitiveInfo", dir, "enable").CombinedOutput(); err != nil {
			t.Fatalf("configure synthetic case-sensitive directory: %v (%s)", err, out)
		}
		for i, name := range []string{"X.cfg", "x.cfg"} {
			f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatalf("create distinct case sibling %q: %v", name, err)
			}
			_, err = fmt.Fprintf(f, "SendEnv PROBE_case%d\n", i)
			closeErr := f.Close()
			if err != nil || closeErr != nil {
				t.Fatalf("write case fixture: %v, %v", err, closeErr)
			}
		}
		probe(t, quoted(filepath.ToSlash(dir)+"/*.cfg"), "case0", "case1")
		probe(t, quoted(filepath.ToSlash(dir)+"/X*.cfg"), "case0")
	})

	t.Run("profile environment overrides", func(t *testing.T) {
		for path, marker := range map[string]string{
			filepath.Join(sshDir, "probe-relative.cfg"): "token_relative",
			filepath.Join(home, "probe-tilde.cfg"):      "token_tilde",
		} {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Remove(path) })
			_, err = fmt.Fprintf(f, "SendEnv PROBE_%s\n", marker)
			closeErr := f.Close()
			if err != nil || closeErr != nil {
				t.Fatalf("write profile fixture: %v, %v", err, closeErr)
			}
		}
		probe(t, "probe-relative.cfg ~/probe-tilde.cfg", "token_relative", "token_tilde")
		for _, variable := range []string{"USERPROFILE", "HOME"} {
			t.Run(variable, func(t *testing.T) {
				decoy := t.TempDir()
				decoySSH := makeDir(t, decoy, ".ssh")
				writeFixture(t, filepath.Join(decoySSH, "probe-relative.cfg"), "SendEnv PROBE_env_relative\n")
				writeFixture(t, filepath.Join(decoy, "probe-tilde.cfg"), "SendEnv PROBE_env_tilde\n")
				t.Setenv(variable, decoy)
				probe(t, "probe-relative.cfg ~/probe-tilde.cfg", "token_relative", "token_tilde")
			})
		}
	})
}
