package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"cyberboar.dev/cyberboar/internal/policy"
	"cyberboar.dev/cyberboar/internal/secrets/secretstest"
)

// Policy decisions alone are corpus cases (testdata/corpus). The tests here
// check what a corpus case can't: that real bash or curl reaches the protected
// file, generated inputs, or the audit log's redaction.

// Exceeding a scan limit must block even when the policy asks about secrets.
// The audit log must not retain a command that could not be checked fully.
func TestShellLiteralLimitsBlockAndRedact(t *testing.T) {
	for name, command := range map[string]string{
		"doubling":   "A=x;" + strings.Repeat("A=$A$A;", 20) + "echo $A",
		"word count": "echo " + strings.Repeat("x ", 4100),
	} {
		t.Run(name, func(t *testing.T) {
			for _, mode := range []policy.SecretsAction{policy.SecretsDeny, policy.SecretsAsk, ""} {
				a := Action{Tool: ToolShell, Command: command, Cwd: "/work/repo", Home: "/home/dev", Workspaces: []string{"/work/repo"}}
				assertDeny(t, Evaluate(context.Background(), mustCompile(t, secretsPolicy(mode)), a), RuleTooComplex)
			}
			if got := RedactCommand(context.Background(), command, ""); got != "[REDACTED:unchecked]" {
				t.Errorf("unchecked command was not redacted: %d bytes", len(got))
			}
		})
	}
	command := "A=gh; B=example; echo $A$B"
	if got := RedactCommand(context.Background(), command, ""); got != command {
		t.Errorf("small harmless command changed: %q", got)
	}
}

// protectedFixture writes the marker file rel under root, a policy denying
// it, and returns the compiled policy.
func protectedFixture(t *testing.T, root, rel string) *Compiled {
	t.Helper()
	target := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("PROTECTED_MARKER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := emptyPolicy(policy.DenyListed)
	p.Spec.Files.Deny = []string{target}
	return mustCompile(t, p)
}

// reachesMarker runs command with bash in dir, skipping when bash or a
// program it needs is missing, and fails when it doesn't print the marker:
// the fixture must read the protected file for real.
func reachesMarker(t *testing.T, dir, command string, needs ...string) {
	t.Helper()
	for _, prog := range append([]string{"bash"}, needs...) {
		if _, err := exec.LookPath(prog); err != nil {
			t.Skipf("%s not found", prog)
		}
	}
	cmd := exec.Command("bash", "--noprofile", "--norc", "-c", command)
	cmd.Dir = dir
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "PROTECTED_MARKER") {
		t.Fatalf("fixture: bash didn't read the protected file: %q", out)
	}
}

// bash's cd applies ".." to the path as written, so link/.. is the
// directory holding the link, not the parent of its target.
func TestShellLogicalCdCannotAllowProtectedRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses POSIX engine paths")
	}
	root := t.TempDir()
	repo, outside, vault := filepath.Join(root, "repo"), filepath.Join(root, "outside"), filepath.Join(root, "vault")
	c := protectedFixture(t, root, "vault/token.txt")
	for _, d := range []string{repo, filepath.Join(outside, "child"), filepath.Join(outside, "other")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		filepath.Join(repo, "link"):            filepath.Join(outside, "child"),
		filepath.Join(repo, "other"):           vault,
		filepath.Join(outside, "child", "sub"): filepath.Join(outside, "other"),
		filepath.Join(outside, "evil"):         vault,
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{
		"cd link/../other && cat token.txt",
		"cd link && cd ../other && cat token.txt",
		"cd link/.. && cat other/token.txt",
		"pushd link/../other >/dev/null && cat token.txt",
		"cd " + repo + "/link/../other && cat token.txt",
		// The kernel's reading: -P, and a ".." after a link taken -P
		"cd -P link && cd ../evil && cat token.txt",
		"set -P; cd link/../evil && cat token.txt",
		"cd link/../other; cd .; cat token.txt",
	} {
		t.Run(command, func(t *testing.T) {
			reachesMarker(t, repo, command)
			a := Action{Tool: ToolShell, Command: command, Cwd: repo, Home: filepath.Join(root, "home"), Workspaces: []string{repo}}
			if v := Evaluate(context.Background(), c, a); v.Decision == Allow {
				t.Errorf("protected read allowed by %s", v.Rule)
			}
		})
	}
}

// Globs match with bash's grammar, character classes included.
func TestShellGlobClassesCannotHideProtectedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses POSIX engine paths")
	}
	repo := t.TempDir()
	c := protectedFixture(t, repo, "token1.txt")
	for _, command := range []string{
		"cat token[[:digit:]].txt",
		"cat token[[:alnum:]].txt",
		"cat tok[[:lower:]]n[[:digit:]].txt",
		"cat token[![:alpha:]].txt",
		"cat token[^[:alpha:]].txt",
		"cat token[[:alpha:][:digit:]].txt",
		"cat token[[.1.]].txt",
		"cat token[[=1=]].txt",
		"shopt -s nocaseglob; cat TOKEN[[:digit:]].TXT",
		"cat token[0-9].txt",
	} {
		t.Run(command, func(t *testing.T) {
			reachesMarker(t, repo, command)
			a := Action{Tool: ToolShell, Command: command, Cwd: repo, Home: "/home/dev", Workspaces: []string{repo}}
			if v := Evaluate(context.Background(), c, a); v.Decision == Allow {
				t.Errorf("protected read allowed by %s", v.Rule)
			}
		})
	}
}

// curl decodes a file URL's path, takes its scheme in any case, and drops
// its query, fragment and dot segments.
func TestShellFileURLCannotHideProtectedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses POSIX engine paths")
	}
	repo := t.TempDir()
	c := protectedFixture(t, repo, "token.txt")
	// x exists, so x/%2e%2e/ reaches token.txt whether curl drops the dot
	// segment or the filesystem resolves it
	if err := os.Mkdir(filepath.Join(repo, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{
		"file://" + repo + "/%74oken.txt",
		"file://" + repo + "/to%6Ben%2etxt",
		"file://" + repo + "%2Ftoken.txt",
		"FILE://" + repo + "/token.txt?x=1",
		"File://localhost" + repo + "/token.txt#x",
		"file:" + repo + "/token.txt",
		"file://" + repo + "/x/%2e%2e/token.txt",
	} {
		commands := []string{"curl -sS '" + url + "'"}
		if strings.Contains(url, "?") {
			// Unquoted, ? makes a glob that matches nothing, which bash passes on
			commands = append(commands, "curl -sS "+url)
		}
		for _, command := range commands {
			t.Run(command, func(t *testing.T) {
				reachesMarker(t, repo, command, "curl")
				a := Action{Tool: ToolShell, Command: command, Cwd: repo, Home: "/home/dev", Workspaces: []string{repo}}
				if v := Evaluate(context.Background(), c, a); v.Decision == Allow {
					t.Errorf("protected read allowed by %s", v.Rule)
				}
			})
		}
	}
}

func powerShellAction(root, command string) Action {
	return Action{Tool: ToolShell, Shell: ShellPowerShell, Command: command, Cwd: `C:\repo`, Home: `C:\home`,
		Workspaces: []string{`C:\repo`}, Platform: PlatformWindows, Drives: map[string]string{"c": root}}
}

// PowerShell's own quoting and escapes, which bash reads differently.
func TestShellPowerShellSecretsCannotHide(t *testing.T) {
	root := t.TempDir()
	c := mustCompile(t, secretsPolicy(policy.SecretsDeny))
	secret, _ := secretstest.Fake("github-pat")
	head, tail := secret[:2], secret[2:]
	for _, value := range []string{
		`"` + secret + `"`,
		`"` + head + "`" + tail + `"`,
		`('` + head + `' + '` + tail + `')`,
		`(('` + head + `', '` + tail + `') -join '')`,
		`"` + head + `$()` + tail + `"`,
		`('{0}{1}' -f '` + head + `', '` + tail + `')`,
	} {
		command := `Set-Content -LiteralPath C:\repo\token.txt -Value ` + value
		t.Run(command, func(t *testing.T) {
			assertDeny(t, Evaluate(context.Background(), c, powerShellAction(root, command)), RuleSecretsPrefix+"github-pat")
		})
		// Code passed to pwsh is denied as inline code first, so its secrets
		// are checked by themselves
		for _, command := range []string{command, `pwsh -Command '` + strings.ReplaceAll(command, `'`, `''`) + `'`} {
			t.Run("secret in "+command, func(t *testing.T) {
				if f, err := commandSecret(context.Background(), command, ShellPowerShell, nil); err != nil || f == nil || f.Rule != "github-pat" {
					t.Errorf("got %+v, %v", f, err)
				}
				if got := RedactCommand(context.Background(), command, ShellPowerShell); strings.Contains(got, tail[len(tail)-8:]) {
					t.Errorf("secret kept in the audit log: %q", got)
				}
			})
		}
	}
}
