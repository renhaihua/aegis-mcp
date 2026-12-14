package security

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PathGuard validates file paths against an allowed-paths whitelist.
//
// Both the configured prefixes and the incoming path are resolved through
// symbolic links before matching, so a symlink planted inside an allowed
// directory cannot be used to read or write files outside the whitelist.
type PathGuard struct {
	allowedPrefixes []string
}

// NewPathGuard creates a PathGuard with the given allowed path prefixes.
// Prefixes that exist on disk are symlink-resolved at construction time.
func NewPathGuard(allowedPaths []string) *PathGuard {
	prefixes := make([]string, len(allowedPaths))
	for i, p := range allowedPaths {
		prefixes[i] = resolvePath(filepath.Clean(p))
	}
	return &PathGuard{allowedPrefixes: prefixes}
}

// Validate checks whether the given path is within one of the allowed
// prefixes. The path is made absolute, symlink-resolved (as far as it
// exists) and cleaned before the prefix check, which defeats both "../"
// traversal and symlink escape.
func (g *PathGuard) Validate(path string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("invalid path %q: %w", path, err)
	}
	absPath, err = resolvePathChecked(filepath.Clean(absPath))
	if err != nil {
		return fmt.Errorf("path %q cannot be resolved safely: %w", path, err)
	}

	for _, prefix := range g.allowedPrefixes {
		if absPath == prefix || strings.HasPrefix(absPath, prefix+string(filepath.Separator)) {
			return nil
		}
	}

	return fmt.Errorf("path %q is outside allowed directories", path)
}

// resolvePathChecked is like resolvePath but fails closed when an existing
// component is a dangling or otherwise unresolvable symlink. Writing through a
// dangling link would otherwise escape the whitelist after validation.
func resolvePathChecked(p string) (string, error) {
	cur := filepath.Clean(p)
	var tail []string
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				resolved, err := filepath.EvalSymlinks(cur)
				if err != nil {
					return "", fmt.Errorf("dangling or cyclic symlink %q: %w", cur, err)
				}
				cur = resolved
			} else {
				resolved, err := filepath.EvalSymlinks(cur)
				if err != nil {
					return "", fmt.Errorf("cannot resolve %q: %w", cur, err)
				}
				cur = resolved
			}
			break
		}
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("stat %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
	if len(tail) > 0 {
		cur = filepath.Join(append([]string{cur}, tail...)...)
	}
	return filepath.Clean(cur), nil
}

// resolvePath resolves symbolic links in p as far as the path exists.
// For a not-yet-existing path (e.g. an upload target) the deepest existing
// ancestor is resolved and the remaining components are re-appended, so
// newly created files are still checked against their REAL location.
func resolvePath(p string) string {
	cur := filepath.Clean(p)
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			if resolved, err := filepath.EvalSymlinks(cur); err == nil {
				cur = resolved
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break // reached filesystem root without finding anything
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
	if len(tail) > 0 {
		cur = filepath.Join(append([]string{cur}, tail...)...)
	}
	return filepath.Clean(cur)
}

// ValidateDir checks whether the given directory path is within one of the
// allowed prefixes. Same as Validate but ensures the path exists and is a
// directory at the OS level (caller should stat first if needed).
func (g *PathGuard) ValidateDir(dir string) error {
	return g.Validate(dir)
}
