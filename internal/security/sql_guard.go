package security

import (
	"fmt"
	"regexp"
	"strings"
)

// SQLGuard validates SQL statements against safety rules.
// Rules:
//   - DROP / TRUNCATE / ALTER / CREATE are forbidden (no DDL)
//   - UPDATE / DELETE must contain a WHERE clause
type SQLGuard struct{}

// NewSQLGuard creates a new SQLGuard.
func NewSQLGuard() *SQLGuard {
	return &SQLGuard{}
}

var (
	// Remove both line and block comments before inspection.
	lineCommentRe  = regexp.MustCompile(`--[^\n]*`)
	blockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	// Collapse whitespace for stable keyword matching.
	multiSpaceRe = regexp.MustCompile(`\s+`)
)

// normalize strips comments, trims, lowercases and collapses whitespace.
func normalize(sql string) string {
	s := stripComments(sql)
	s = strings.TrimSpace(s)
	s = multiSpaceRe.ReplaceAllString(s, " ")
	return strings.ToLower(s)
}

// stripComments removes line and block comments from the SQL text.
func stripComments(sql string) string {
	s := lineCommentRe.ReplaceAllString(sql, " ")
	return blockCommentRe.ReplaceAllString(s, " ")
}

// Validate checks whether the given SQL is permitted.
// Returns nil if allowed, or an error describing the rejection reason.
func (g *SQLGuard) Validate(sql string) error {
	trimmed := strings.TrimSpace(sql)
	if trimmed == "" {
		return fmt.Errorf("sql must not be empty")
	}

	// MySQL executes the contents of versioned comments (/*!50000 ... */).
	// Stripping them as ordinary comments would let DDL slip past the guard.
	if strings.Contains(trimmed, "/*!") {
		return fmt.Errorf("executable SQL comments (/*! ... */) are forbidden")
	}

	// Strip comments BEFORE counting statements: semicolons inside
	// comments must not affect the single-statement rule, keeping the
	// guard consistent with how the MySQL engine parses the statement.
	stripped := strings.TrimSpace(stripComments(trimmed))
	if strings.Count(stripped, ";") > 1 {
		return fmt.Errorf("only a single SQL statement is allowed per request")
	}
	stripped = strings.TrimRight(stripped, ";")
	stripped = strings.TrimSpace(stripped)
	if stripped == "" {
		return fmt.Errorf("sql must not be empty")
	}

	norm := normalize(stripped)

	// Forbidden DDL / admin keywords — match as whole words at start or anywhere.
	forbidden := []string{"drop", "truncate", "alter", "create", "rename", "grant", "revoke", "lock", "unlock", "flush", "shutdown"}
	for _, kw := range forbidden {
		// Match keyword as a whole word.
		pat := `(?:^|\s)` + kw + `(?:\s|$)`
		if matched, _ := regexp.MatchString(pat, norm); matched {
			return fmt.Errorf("SQL keyword %q is forbidden for safety", strings.ToUpper(kw))
		}
	}

	// UPDATE / DELETE must have a WHERE clause.
	if strings.HasPrefix(norm, "update") || strings.HasPrefix(norm, "delete") {
		if !strings.Contains(norm, " where ") {
			return fmt.Errorf("%s without WHERE clause is forbidden", strings.ToUpper(norm[:6]))
		}
	}

	return nil
}
