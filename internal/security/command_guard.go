package security

import (
	"fmt"
	"path/filepath"
	"strings"
)

// dangerousEnvVars can turn an allowed binary into arbitrary code execution.
var dangerousEnvVars = map[string]bool{
	"LD_PRELOAD":            true,
	"LD_LIBRARY_PATH":       true,
	"LD_AUDIT":              true,
	"DYLD_INSERT_LIBRARIES": true,
	"DYLD_LIBRARY_PATH":     true,
	"BASH_ENV":              true,
	"ENV":                   true,
	"IFS":                   true,
	"SHELLOPTS":             true,
	"BASHOPTS":              true,
	"PYTHONPATH":            true,
	"PYTHONSTARTUP":         true,
	"PERL5OPT":              true,
	"NODE_OPTIONS":          true,
}

// ValidateMavenArgs rejects Maven options that can load attacker-controlled
// code or configuration from outside the build directory.
func ValidateMavenArgs(args []string) error {
	forbiddenPrefixes := []string{
		"-dmaven.ext.class.path",
		"-dmaven.repo.local",
		"-dmaven.multimoduleprojectdirectory",
		"--settings",
		"-s",
		"--global-settings",
		"-gs",
		"--file",
		"-f",
	}
	for _, arg := range args {
		lower := strings.ToLower(arg)
		for _, p := range forbiddenPrefixes {
			if lower == p || strings.HasPrefix(lower, p+"=") {
				return fmt.Errorf("maven option %q is not allowed", arg)
			}
		}
		if strings.Contains(lower, "exec-maven-plugin") || strings.HasPrefix(lower, "exec:") {
			return fmt.Errorf("maven goal %q is not allowed", arg)
		}
	}
	return nil
}

var shellBinaries = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "ksh": true,
	"zsh": true, "fish": true, "busybox": true,
}

// CommandGuard validates shell commands against allow/block lists.
//
// The command is executed by the tool via `sh -c`, so a naive prefix check
// on the whole string is trivially bypassed ("ls; rm -rf /"). Instead the
// guard:
//  1. rejects shell injection syntax outright (command substitution,
//     process substitution, I/O redirection) -- see splitCommand;
//  2. splits the command into simple commands at ;, &&, ||, |, & and
//     newlines (quote-aware) and validates EACH of them;
//  3. matches allow-list prefixes with a word boundary, so "ls" no longer
//     matches "lsattr";
//  4. refuses inline execution through sh/bash -c / -s, which would
//     otherwise turn a "bash" whitelist entry into an unrestricted shell.
type CommandGuard struct {
	allowedPrefixes []string
	blockedPatterns []string
}

// NewCommandGuard creates a CommandGuard.
// If allowedPrefixes is empty, all commands are allowed (except blocked ones
// and dangerous shell syntax).
func NewCommandGuard(allowedPrefixes, blockedPatterns []string) *CommandGuard {
	return &CommandGuard{
		allowedPrefixes: allowedPrefixes,
		blockedPatterns: blockedPatterns,
	}
}

// Validate checks whether the given command is permitted.
// A leading "sudo " prefix is stripped from each simple command before
// allow-list matching, so "sudo systemctl restart app" is validated against
// "systemctl". The blocked-pattern check runs against the full original
// command (including sudo).
func (g *CommandGuard) Validate(command string) error {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return fmt.Errorf("command must not be empty")
	}

	// Check blocked patterns first (deny-list takes priority), against the
	// full command including any sudo prefix.
	lower := strings.ToLower(trimmed)
	for _, blocked := range g.blockedPatterns {
		if strings.Contains(lower, strings.ToLower(blocked)) {
			return fmt.Errorf("command matches blocked pattern %q", blocked)
		}
	}

	// Split into simple commands; this also rejects dangerous shell syntax.
	parts, err := splitCommand(trimmed)
	if err != nil {
		return err
	}

	// Every simple command must pass the allow-list independently.
	for _, part := range parts {
		if err := g.validateSimple(part); err != nil {
			return err
		}
	}
	return nil
}

// validateSimple validates a single simple command (no separators).
func (g *CommandGuard) validateSimple(part string) error {
	effective := strings.TrimSpace(part)

	// Strip leading environment assignments (FOO=bar cmd ...), but refuse
	// variables that can inject code into an otherwise allowed binary.
	for {
		fields := strings.Fields(effective)
		if len(fields) == 0 {
			return nil // e.g. trailing assignments only; nothing executed
		}
		if isEnvAssignment(fields[0]) {
			name := fields[0][:strings.Index(fields[0], "=")]
			if dangerousEnvVars[strings.ToUpper(name)] {
				return fmt.Errorf("environment variable %s is not allowed", name)
			}
			effective = strings.TrimSpace(strings.TrimPrefix(effective, fields[0]))
			continue
		}
		break
	}

	// Strip sudo and its options (e.g. "sudo -u root", "sudo -E") for
	// allow-list matching; the wrapped command is still validated.
	if strings.HasPrefix(effective, "sudo ") {
		fields := strings.Fields(effective)
		i := 1
		for i < len(fields) && strings.HasPrefix(fields[i], "-") {
			// Options that take a separate argument.
			if fields[i] == "-u" || fields[i] == "-g" || fields[i] == "-p" || fields[i] == "-C" {
				i += 2
				continue
			}
			i++
		}
		if i < len(fields) {
			effective = strings.Join(fields[i:], " ")
		} else {
			return fmt.Errorf("sudo without a command is not allowed")
		}
	}

	// `env VAR=x cmd` can inject the same dangerous variables; unwrap it.
	if fields := strings.Fields(effective); len(fields) > 0 && filepath.Base(fields[0]) == "env" {
		i := 1
		for i < len(fields) && strings.HasPrefix(fields[i], "-") {
			i++
		}
		for i < len(fields) && isEnvAssignment(fields[i]) {
			name := fields[i][:strings.Index(fields[i], "=")]
			if dangerousEnvVars[strings.ToUpper(name)] {
				return fmt.Errorf("environment variable %s is not allowed", name)
			}
			i++
		}
		if i >= len(fields) {
			return fmt.Errorf("env without a command is not allowed")
		}
		effective = strings.Join(fields[i:], " ")
	}

	// sh/bash may only run script files, never inline command strings.
	if err := checkShellInvocation(effective); err != nil {
		return err
	}

	// If no allow-list is configured, permit everything not blocked.
	if len(g.allowedPrefixes) == 0 {
		return nil
	}

	for _, prefix := range g.allowedPrefixes {
		if matchPrefix(effective, prefix) {
			return nil
		}
	}
	return fmt.Errorf("command %q does not match any allowed prefix", firstWord(effective))
}

// matchPrefix reports whether cmd matches an allow-list prefix with a proper
// word boundary: exact match, followed by whitespace, or -- for path-style
// prefixes ending in "/" -- followed by the rest of the path.
func matchPrefix(cmd, prefix string) bool {
	if prefix == "" {
		return false
	}
	if !strings.HasPrefix(cmd, prefix) {
		return false
	}
	if len(cmd) == len(prefix) {
		return true
	}
	next := cmd[len(prefix)]
	if next == ' ' || next == '\t' {
		return true
	}
	return strings.HasSuffix(prefix, "/")
}

// firstWord returns the first whitespace-delimited token (for error messages).
func firstWord(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return s
	}
	return fields[0]
}

// isEnvAssignment reports whether tok looks like VAR=value.
func isEnvAssignment(tok string) bool {
	eq := strings.Index(tok, "=")
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	for i, r := range name {
		switch {
		case r == '_':
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// checkShellInvocation restricts sh/bash to script-file execution.
// "sh -c '...'", "bash -s" (read from stdin) and process substitution would
// bypass the allow-list entirely, so they are always rejected.
func checkShellInvocation(effective string) error {
	fields := strings.Fields(effective)
	if len(fields) == 0 {
		return nil
	}
	cmd := filepath.Base(fields[0])
	if !shellBinaries[cmd] {
		return nil
	}
	for _, arg := range fields[1:] {
		if arg == "-c" || arg == "-s" || arg == "--" {
			return fmt.Errorf("%s with %q (inline command) is not allowed; run script files instead", cmd, arg)
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") {
			// Clustered short flags such as -ec or -xc still enable -c.
			for _, ch := range arg[1:] {
				if ch == 'c' || ch == 's' {
					return fmt.Errorf("%s with option %q is not allowed; run script files instead", cmd, arg)
				}
			}
		}
	}
	return nil
}

// splitCommand splits a command line into simple commands at shell separators
// (;, &&, ||, |, &, newline) while honoring single/double quotes. It rejects
// syntax that can smuggle arbitrary execution or file writes past the
// allow-list:
//   - command substitution: `...` and $(...)   (also active inside "...")
//   - process substitution: <(...) and >(...)
//   - I/O redirection: < and >                 (also active inside "...")
//
// Inside single quotes everything is literal, matching sh semantics.
func splitCommand(cmd string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inSingle, inDouble := false, false

	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			parts = append(parts, s)
		}
		cur.Reset()
	}

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
			cur.WriteByte(c)
		case c == '\'':
			inSingle = true
			cur.WriteByte(c)
		case c == '\\':
			// Escaped character is literal (covers \" and \\ outside quotes).
			cur.WriteByte(c)
			if i+1 < len(cmd) {
				i++
				cur.WriteByte(cmd[i])
			}
		case inDouble:
			if c == '"' {
				inDouble = false
				cur.WriteByte(c)
				continue
			}
			// Command substitution is still active inside double quotes.
			if c == '`' {
				return nil, fmt.Errorf("command substitution (`...`) is not allowed")
			}
			if c == '$' && i+1 < len(cmd) && cmd[i+1] == '(' {
				return nil, fmt.Errorf("command substitution $(...) is not allowed")
			}
			cur.WriteByte(c)
		case c == '"':
			inDouble = true
			cur.WriteByte(c)
		case c == '`':
			return nil, fmt.Errorf("command substitution (`...`) is not allowed")
		case c == '$' && i+1 < len(cmd) && cmd[i+1] == '(':
			return nil, fmt.Errorf("command substitution $(...) is not allowed")
		case c == '>' || c == '<':
			// Process substitution or redirection.
			if c == '<' && i+1 < len(cmd) && cmd[i+1] == '(' {
				return nil, fmt.Errorf("process substitution <(...) is not allowed")
			}
			if c == '>' && i+1 < len(cmd) && cmd[i+1] == '(' {
				return nil, fmt.Errorf("process substitution >(...) is not allowed")
			}
			return nil, fmt.Errorf("I/O redirection (%q) is not allowed", string(c))
		case c == ';' || c == '|' || c == '&' || c == '\n':
			// && and || are just two consecutive separators; the empty
			// segment between them is dropped by flush().
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	if inSingle || inDouble {
		return nil, fmt.Errorf("unbalanced quotes in command")
	}
	flush()

	if len(parts) == 0 {
		return nil, fmt.Errorf("command must not be empty")
	}
	return parts, nil
}
