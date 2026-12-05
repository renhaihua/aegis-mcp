package security

import (
	"fmt"
	"strings"
)

// ParseShellArgv tokenizes a command line into an argv slice WITHOUT involving
// a shell. It is intentionally conservative: shell control/expansion characters
// are rejected outright so no caller can accidentally reintroduce `sh -c`
// semantics. Quotes are honored only for grouping, then removed.
func ParseShellArgv(command string) ([]string, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, fmt.Errorf("command must not be empty")
	}

	var argv []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	hasToken := false

	flush := func() {
		if hasToken {
			argv = append(argv, cur.String())
			cur.Reset()
			hasToken = false
		}
	}

	for i := 0; i < len(command); i++ {
		c := command[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
				continue
			}
			cur.WriteByte(c)
		case c == '\'':
			inSingle = true
			hasToken = true
		case c == '\\':
			if i+1 >= len(command) {
				return nil, fmt.Errorf("dangling escape at end of command")
			}
			i++
			cur.WriteByte(command[i])
			hasToken = true
		case inDouble:
			if c == '"' {
				inDouble = false
				continue
			}
			if isShellControl(c) {
				return nil, fmt.Errorf("shell control character %q is not allowed", string(c))
			}
			cur.WriteByte(c)
		case c == '"':
			inDouble = true
			hasToken = true
		case isShellControl(c):
			return nil, fmt.Errorf("shell control character %q is not allowed", string(c))
		case c == ' ' || c == '\t':
			flush()
		default:
			cur.WriteByte(c)
			hasToken = true
		}
	}
	if inSingle || inDouble {
		return nil, fmt.Errorf("unbalanced quotes in command")
	}
	flush()

	if len(argv) == 0 {
		return nil, fmt.Errorf("command must not be empty")
	}
	return argv, nil
}

func isShellControl(c byte) bool {
	switch c {
	case ';', '&', '|', '<', '>', '`', '$', '(', ')', '{', '}', '\n', '\r':
		return true
	}
	return false
}
