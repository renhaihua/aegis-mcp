package security

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var fileOrientedCommands = map[string]bool{
	"cat":   true,
	"head":  true,
	"tail":  true,
	"grep":  true,
	"egrep": true,
	"fgrep": true,
	"ls":    true,
	"find":  true,
	"cp":    true,
	"mv":    true,
	"chmod": true,
	"chown": true,
	"tar":   true,
	"unzip": true,
	"zip":   true,
	"stat":  true,
	"wc":    true,
	"rm":    true,
	"sed":   true,
	"awk":   true,
	"gawk":  true,
	"mawk":  true,
	"tee":   true,
	"ln":    true,
	"touch": true,
	"mkdir": true,
	"less":  true,
	"more":  true,
	"diff":  true,
	"du":    true,
}

// ValidateCommandPaths ensures that file arguments passed to executed commands
// cannot bypass PathGuard (e.g. `cat /etc/hosts` or `java -jar /etc/evil.jar`).
func ValidateCommandPaths(argv []string, workDir string, pg *PathGuard) error {
	if pg == nil {
		return nil
	}
	if len(argv) == 0 {
		return fmt.Errorf("command must not be empty")
	}

	cmd, args := unwrapArgvPrefix(argv)
	if cmd == "" {
		return fmt.Errorf("command must not be empty")
	}
	baseCmd := filepath.Base(cmd)

	// Block dangerous sub-flags that spawn subcommands or write arbitrary files.
	if err := checkDangerousCommandArgs(baseCmd, args); err != nil {
		return err
	}

	if fileOrientedCommands[baseCmd] {
		if err := validateFileCommandArgs(baseCmd, args, workDir, pg); err != nil {
			return err
		}
	}

	return validateGenericPathLikeArgs(args, workDir, pg)
}

func unwrapArgvPrefix(argv []string) (string, []string) {
	i := 0
	for i < len(argv) {
		tok := argv[i]
		if isEnvAssignment(tok) {
			i++
			continue
		}
		base := filepath.Base(tok)
		if base == "sudo" {
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if argv[i] == "-u" || argv[i] == "-g" || argv[i] == "-p" || argv[i] == "-C" {
					i += 2
					continue
				}
				i++
			}
			continue
		}
		if base == "env" {
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				i++
			}
			for i < len(argv) && isEnvAssignment(argv[i]) {
				i++
			}
			continue
		}
		return tok, argv[i+1:]
	}
	return "", nil
}

func checkDangerousCommandArgs(baseCmd string, args []string) error {
	switch baseCmd {
	case "find":
		for _, a := range args {
			switch a {
			case "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprintf", "-fls":
				return fmt.Errorf("find option %q is not allowed", a)
			}
		}
	case "tar":
		for _, a := range args {
			low := strings.ToLower(a)
			if a == "-I" ||
				strings.HasPrefix(low, "--checkpoint-action") ||
				strings.HasPrefix(low, "--to-command") ||
				strings.HasPrefix(low, "--use-compress-program") ||
				strings.HasPrefix(low, "--rsh-command") {
				return fmt.Errorf("tar option %q is not allowed", a)
			}
		}
	case "awk", "gawk", "mawk":
		for _, a := range args {
			if strings.Contains(strings.ToLower(a), "system(") {
				return fmt.Errorf("awk system() execution is not allowed")
			}
		}
	case "sed":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-e" || a == "--expression" {
				if i+1 < len(args) && hasDangerousSedScript(args[i+1]) {
					return fmt.Errorf("sed execution/write script is not allowed")
				}
				i++
				continue
			}
			if strings.HasPrefix(a, "--expression=") && hasDangerousSedScript(strings.TrimPrefix(a, "--expression=")) {
				return fmt.Errorf("sed execution/write script is not allowed")
			}
			if !strings.HasPrefix(a, "-") && i == 0 && hasDangerousSedScript(a) {
				return fmt.Errorf("sed execution/write script is not allowed")
			}
		}
	}
	return nil
}

func hasDangerousSedScript(script string) bool {
	for _, stmt := range strings.Split(script, ";") {
		s := strings.TrimSpace(stmt)
		if s == "e" || strings.HasPrefix(s, "e ") || strings.HasPrefix(s, "w ") || strings.HasPrefix(s, "W ") {
			return true
		}
		// Detect s///e substitute-and-execute modifier.
		if strings.HasPrefix(s, "s") && len(s) > 3 {
			delim := s[1]
			parts := strings.Split(s[2:], string(delim))
			if len(parts) >= 3 && strings.ContainsRune(parts[len(parts)-1], 'e') {
				return true
			}
		}
	}
	return false
}

func validateFileCommandArgs(baseCmd string, args []string, workDir string, pg *PathGuard) error {
	switch baseCmd {
	case "grep", "egrep", "fgrep":
		return validateGrepArgs(args, workDir, pg)
	case "find":
		return validateFindArgs(args, workDir, pg)
	case "tar":
		return validateTarArgs(args, workDir, pg)
	case "chmod", "chown":
		return validateFirstNonOptSkipped(args, workDir, pg)
	case "sed":
		return validateScriptedFileArgs(args, workDir, pg, true)
	case "awk", "gawk", "mawk":
		return validateScriptedFileArgs(args, workDir, pg, false)
	case "head", "tail":
		return validateHeadTailArgs(args, workDir, pg)
	case "unzip":
		return validateUnzipArgs(args, workDir, pg)
	default:
		return validateStandardFileArgs(args, workDir, pg)
	}
}

func validateGrepArgs(args []string, workDir string, pg *PathGuard) error {
	hasExplicitPattern := false
	var positionals []string
	endOfFlags := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") && a != "-" {
			if a == "-e" || a == "--regexp" {
				hasExplicitPattern = true
				i++
				continue
			}
			if strings.HasPrefix(a, "--regexp=") || strings.HasPrefix(a, "-e") && len(a) > 2 {
				hasExplicitPattern = true
				continue
			}
			if a == "-f" || a == "--file" {
				hasExplicitPattern = true
				if i+1 < len(args) {
					if err := validateArgPath(args[i+1], workDir, pg); err != nil {
						return err
					}
					i++
				}
				continue
			}
			if strings.HasPrefix(a, "--file=") {
				hasExplicitPattern = true
				if err := validateArgPath(strings.TrimPrefix(a, "--file="), workDir, pg); err != nil {
					return err
				}
				continue
			}
			if a == "-A" || a == "-B" || a == "-C" || a == "-m" || a == "--max-count" ||
				a == "--after-context" || a == "--before-context" || a == "--context" ||
				a == "--label" || a == "--exclude" || a == "--include" || a == "--exclude-dir" ||
				a == "-d" || a == "--directories" || a == "-D" || a == "--devices" {
				i++
			}
			continue
		}
		positionals = append(positionals, a)
	}

	startIdx := 0
	if !hasExplicitPattern && len(positionals) > 0 {
		// First positional is the search pattern unless it has explicit path form
		// (covered by generic path check anyway).
		startIdx = 1
	}
	for _, p := range positionals[startIdx:] {
		if err := validateArgPath(p, workDir, pg); err != nil {
			return err
		}
	}
	return nil
}

func validateFindArgs(args []string, workDir string, pg *PathGuard) error {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "-H" || a == "-L" || a == "-P" {
			i++
			continue
		}
		if a == "-D" && i+1 < len(args) {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-O") {
			i++
			continue
		}
		break
	}

	var paths []string
	for ; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") || a == "!" || a == "(" || a == ")" {
			break
		}
		paths = append(paths, a)
	}
	if len(paths) == 0 {
		// find without explicit path searches "."
		return validateArgPath(".", workDir, pg)
	}
	for _, p := range paths {
		if err := validateArgPath(p, workDir, pg); err != nil {
			return err
		}
	}
	return nil
}

func validateTarArgs(args []string, workDir string, pg *PathGuard) error {
	seenMode := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			for _, p := range args[i+1:] {
				if err := validateArgPath(p, workDir, pg); err != nil {
					return err
				}
			}
			return nil
		}
		if a == "-C" || a == "--directory" {
			if i+1 < len(args) {
				if err := validateArgPath(args[i+1], workDir, pg); err != nil {
					return err
				}
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--directory=") {
			if err := validateArgPath(strings.TrimPrefix(a, "--directory="), workDir, pg); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(a, "-C") && len(a) > 2 {
			if err := validateArgPath(a[2:], workDir, pg); err != nil {
				return err
			}
			continue
		}
		if a == "-f" || a == "--file" {
			seenMode = true
			if i+1 < len(args) {
				if err := validateArgPath(args[i+1], workDir, pg); err != nil {
					return err
				}
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--file=") {
			seenMode = true
			if err := validateArgPath(strings.TrimPrefix(a, "--file="), workDir, pg); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			seenMode = true
			if !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'f') {
				idx := strings.IndexByte(a[1:], 'f') + 1
				if idx+1 < len(a) {
					if err := validateArgPath(a[idx+1:], workDir, pg); err != nil {
						return err
					}
				} else if i+1 < len(args) {
					if err := validateArgPath(args[i+1], workDir, pg); err != nil {
						return err
					}
					i++
				}
			}
			continue
		}
		if !seenMode && !strings.ContainsAny(a, "/.") {
			// Traditional bundled flags like `tar czf out.tar /dir`
			seenMode = true
			if strings.ContainsRune(a, 'f') && i+1 < len(args) {
				if err := validateArgPath(args[i+1], workDir, pg); err != nil {
					return err
				}
				i++
			}
			continue
		}
		if err := validateArgPath(a, workDir, pg); err != nil {
			return err
		}
	}
	return nil
}

func validateFirstNonOptSkipped(args []string, workDir string, pg *PathGuard) error {
	skippedFirst := false
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") && a != "-" {
			continue
		}
		if !skippedFirst {
			skippedFirst = true
			continue
		}
		if err := validateArgPath(a, workDir, pg); err != nil {
			return err
		}
	}
	return nil
}

func validateScriptedFileArgs(args []string, workDir string, pg *PathGuard, hasExprFlag bool) error {
	hasExplicitScript := false
	var positionals []string
	endOfFlags := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") && a != "-" {
			if a == "-f" || a == "--file" {
				hasExplicitScript = true
				if i+1 < len(args) {
					if err := validateArgPath(args[i+1], workDir, pg); err != nil {
						return err
					}
					i++
				}
				continue
			}
			if strings.HasPrefix(a, "--file=") {
				hasExplicitScript = true
				if err := validateArgPath(strings.TrimPrefix(a, "--file="), workDir, pg); err != nil {
					return err
				}
				continue
			}
			if hasExprFlag && (a == "-e" || a == "--expression") {
				hasExplicitScript = true
				i++
				continue
			}
			if hasExprFlag && strings.HasPrefix(a, "--expression=") {
				hasExplicitScript = true
				continue
			}
			if !hasExprFlag && (a == "-F" || a == "-v") {
				i++
				continue
			}
			continue
		}
		positionals = append(positionals, a)
	}

	startIdx := 0
	if !hasExplicitScript && len(positionals) > 0 {
		startIdx = 1
	}
	for _, p := range positionals[startIdx:] {
		if err := validateArgPath(p, workDir, pg); err != nil {
			return err
		}
	}
	return nil
}

func validateHeadTailArgs(args []string, workDir string, pg *PathGuard) error {
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") && a != "-" {
			if a == "-n" || a == "-c" || a == "--lines" || a == "--bytes" || a == "-s" || a == "--sleep-interval" {
				i++
			}
			continue
		}
		if err := validateArgPath(a, workDir, pg); err != nil {
			return err
		}
	}
	return nil
}

func validateUnzipArgs(args []string, workDir string, pg *PathGuard) error {
	endOfFlags := false
	checkedArchive := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") && a != "-" {
			if a == "-d" {
				if i+1 < len(args) {
					if err := validateArgPath(args[i+1], workDir, pg); err != nil {
						return err
					}
					i++
				}
				continue
			}
			if strings.HasPrefix(a, "-d") && len(a) > 2 {
				if err := validateArgPath(a[2:], workDir, pg); err != nil {
					return err
				}
				continue
			}
			if a == "-x" {
				// Remaining args after -x are archive entry exclusion globs.
				break
			}
			continue
		}
		if !checkedArchive {
			if err := validateArgPath(a, workDir, pg); err != nil {
				return err
			}
			checkedArchive = true
		}
	}
	return nil
}

func validateStandardFileArgs(args []string, workDir string, pg *PathGuard) error {
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") && a != "-" {
			if a == "-f" || a == "--file" || a == "-t" || a == "--target-directory" ||
				a == "-o" || a == "--output" || a == "-C" || a == "--directory" {
				if i+1 < len(args) {
					if err := validateArgPath(args[i+1], workDir, pg); err != nil {
						return err
					}
					i++
				}
				continue
			}
			for _, eqPrefix := range []string{"--file=", "--target-directory=", "--output=", "--directory="} {
				if strings.HasPrefix(a, eqPrefix) {
					if err := validateArgPath(strings.TrimPrefix(a, eqPrefix), workDir, pg); err != nil {
						return err
					}
					break
				}
			}
			continue
		}
		if err := validateArgPath(a, workDir, pg); err != nil {
			return err
		}
	}
	return nil
}

func validateGenericPathLikeArgs(args []string, workDir string, pg *PathGuard) error {
	for _, arg := range args {
		candidates := []string{arg}
		if eq := strings.IndexByte(arg, '='); eq > 0 && eq+1 < len(arg) {
			candidates = append(candidates, arg[eq+1:])
		}
		for _, cand := range candidates {
			if looksLikeFilesystemPath(cand) {
				if err := validateArgPath(cand, workDir, pg); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func looksLikeFilesystemPath(arg string) bool {
	if arg == "" {
		return false
	}
	low := strings.ToLower(arg)
	for _, scheme := range []string{"http://", "https://", "ftp://", "tcp://", "udp://", "unix://", "jdbc:", "ws://", "wss://"} {
		if strings.HasPrefix(low, scheme) {
			return false
		}
	}
	if strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") ||
		arg == "~" || strings.HasPrefix(arg, "~/") || arg == ".." {
		return true
	}
	return strings.Contains(arg, "../") || strings.Contains(arg, "/..")
}

func validateArgPath(raw string, workDir string, pg *PathGuard) error {
	if raw == "" || raw == "-" {
		return nil
	}
	if raw == "~" || strings.HasPrefix(raw, "~/") {
		return fmt.Errorf("home directory path %q is not allowed", raw)
	}
	resolved := raw
	if !filepath.IsAbs(resolved) {
		base := strings.TrimSpace(workDir)
		if base == "" {
			wd, err := os.Getwd()
			if err != nil {
				return fmt.Errorf("cannot resolve relative path %q: %w", raw, err)
			}
			base = wd
		}
		resolved = filepath.Join(base, resolved)
	}
	return pg.Validate(resolved)
}
