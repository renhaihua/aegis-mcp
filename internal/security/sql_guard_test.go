package security

import (
	"testing"
)

func TestSQLGuardAllowedStatements(t *testing.T) {
	g := NewSQLGuard()

	allowed := []string{
		"SELECT * FROM users",
		"select id, name from users where id = 1",
		"INSERT INTO users (name) VALUES ('test')",
		"UPDATE users SET name = 'test' WHERE id = 1",
		"DELETE FROM users WHERE id = 1",
		"SHOW TABLES",
		"DESCRIBE users",
		"EXPLAIN SELECT * FROM users",
		"SELECT COUNT(*) FROM orders WHERE status = 'active'",
	}

	for _, sql := range allowed {
		if err := g.Validate(sql); err != nil {
			t.Errorf("expected ALLOW for %q, got: %v", sql, err)
		}
	}
}

func TestSQLGuardForbiddenDDL(t *testing.T) {
	g := NewSQLGuard()

	forbidden := []string{
		"DROP TABLE users",
		"drop table users",
		"TRUNCATE TABLE logs",
		"ALTER TABLE users ADD COLUMN age INT",
		"CREATE TABLE test (id INT)",
		"RENAME TABLE old TO new",
		"GRANT ALL ON db TO user",
		"REVOKE ALL ON db FROM user",
		"LOCK TABLE users",
		"UNLOCK TABLE users",
		"FLUSH PRIVILEGES",
		"SHUTDOWN",
	}

	for _, sql := range forbidden {
		if err := g.Validate(sql); err == nil {
			t.Errorf("expected DENY for %q, got nil", sql)
		}
	}
}

func TestSQLGuardUpdateDeleteWithoutWhere(t *testing.T) {
	g := NewSQLGuard()

	cases := []struct {
		sql     string
		allowed bool
	}{
		{"UPDATE users SET name = 'x' WHERE id = 1", true},
		{"UPDATE users SET name = 'x'", false},
		{"DELETE FROM users WHERE id > 0", true},
		{"DELETE FROM users", false},
		{"delete from logs", false},
		{"Delete From logs Where id = 1", true},
	}

	for _, tc := range cases {
		err := g.Validate(tc.sql)
		if tc.allowed && err != nil {
			t.Errorf("expected ALLOW for %q, got: %v", tc.sql, err)
		}
		if !tc.allowed && err == nil {
			t.Errorf("expected DENY for %q, got nil", tc.sql)
		}
	}
}

func TestSQLGuardComments(t *testing.T) {
	g := NewSQLGuard()

	// Line comments should be stripped before inspection.
	if err := g.Validate("SELECT * FROM users -- this is a comment"); err != nil {
		t.Errorf("line comment should be stripped: %v", err)
	}

	// Block comments should be stripped.
	if err := g.Validate("SELECT /* columns */ * FROM users"); err != nil {
		t.Errorf("block comment should be stripped: %v", err)
	}

	// Semicolons inside comments should not affect single-statement rule.
	if err := g.Validate("SELECT * FROM users -- has ; semicolon"); err != nil {
		t.Errorf("semicolon in line comment should not matter: %v", err)
	}
	if err := g.Validate("SELECT * /* ; */ FROM users"); err != nil {
		t.Errorf("semicolon in block comment should not matter: %v", err)
	}

	// DDL hidden in comments should not trigger.
	if err := g.Validate("SELECT * FROM users /* DROP TABLE */"); err != nil {
		t.Errorf("DDL keyword in comment should be ignored: %v", err)
	}
}

func TestSQLGuardMultipleStatements(t *testing.T) {
	g := NewSQLGuard()

	// Multiple statements separated by semicolons.
	if err := g.Validate("SELECT 1; SELECT 2;"); err == nil {
		t.Error("multiple statements must be rejected")
	}
	if err := g.Validate("SELECT 1;;SELECT 2"); err == nil {
		t.Error("double semicolons must be rejected")
	}

	// Single trailing semicolon is fine.
	if err := g.Validate("SELECT * FROM users;"); err != nil {
		t.Errorf("single trailing semicolon should be allowed: %v", err)
	}

	// Single statement no semicolon.
	if err := g.Validate("SELECT * FROM users"); err != nil {
		t.Errorf("single statement without semicolon should be allowed: %v", err)
	}
}

func TestSQLGuardEmptyInput(t *testing.T) {
	g := NewSQLGuard()

	if err := g.Validate(""); err == nil {
		t.Error("empty SQL must be rejected")
	}
	if err := g.Validate("   "); err == nil {
		t.Error("whitespace-only SQL must be rejected")
	}
	if err := g.Validate(";"); err == nil {
		t.Error("lone semicolon must be rejected")
	}
	if err := g.Validate("-- comment only"); err == nil {
		t.Error("comment-only SQL must be rejected (empty after stripping)")
	}
}

func TestSQLGuardCaseInsensitive(t *testing.T) {
	g := NewSQLGuard()

	// Mixed case DDL should still be caught.
	mixedDDL := []string{
		"Drop TABLE users",
		"dRoP table users",
		"Truncate TABLE logs",
		"Alter table users add column x int",
		"Create table t (id int)",
	}
	for _, sql := range mixedDDL {
		if err := g.Validate(sql); err == nil {
			t.Errorf("expected DENY for mixed-case DDL %q, got nil", sql)
		}
	}
}

func TestSQLGuardWholeWordMatching(t *testing.T) {
	g := NewSQLGuard()

	// Keywords as substrings should NOT trigger.
	allowed := []string{
		"SELECT * FROM dropdown_items", // "drop" in "dropdown"
		"SELECT * FROM alter_ego",      // "alter" in "alter_ego"
		"SELECT * FROM create_log",     // "create" in "create_log"
		"SELECT * FROM user_locks",     // "lock" in "locks"
	}
	for _, sql := range allowed {
		if err := g.Validate(sql); err != nil {
			t.Errorf("expected ALLOW for substring case %q, got: %v", sql, err)
		}
	}
}

func TestSQLGuardRejectsExecutableComments(t *testing.T) {
	g := NewSQLGuard()
	denied := []string{
		"/*!50000 DROP TABLE users */",
		"SELECT 1; /*!50000 DROP TABLE users */",
		"/*!50000 DELETE FROM users */",
	}
	for _, sql := range denied {
		if err := g.Validate(sql); err == nil {
			t.Errorf("expected DENY for executable comment %q", sql)
		}
	}
}

func TestStripComments(t *testing.T) {
	cases := []struct {
		input, want string
	}{
		{"SELECT 1 -- comment\n", "SELECT 1  \n"},
		{"SELECT /* block */ 1", "SELECT   1"},
		{"/* leading */ SELECT 1 /* trailing */", "  SELECT 1  "},
	}
	for _, tc := range cases {
		got := stripComments(tc.input)
		if got != tc.want {
			t.Errorf("stripComments(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}
