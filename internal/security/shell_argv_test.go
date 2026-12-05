package security

import (
	"reflect"
	"testing"
)

func TestParseShellArgv(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []string
		wantErr bool
	}{
		{"simple", "go build ./...", []string{"go", "build", "./..."}, false},
		{"single quotes", "echo 'hello world'", []string{"echo", "hello world"}, false},
		{"double quotes", `echo "hello world"`, []string{"echo", "hello world"}, false},
		{"escaped space", `echo hello\ world`, []string{"echo", "hello world"}, false},
		{"script path", "./build.sh --flag", []string{"./build.sh", "--flag"}, false},
		{"semicolon", "echo hi; rm -rf /", nil, true},
		{"and", "mkdir -p dist && echo ok", nil, true},
		{"pipe", "cat a | grep b", nil, true},
		{"redirect", "echo hi > out.txt", nil, true},
		{"subshell", "echo $(whoami)", nil, true},
		{"backtick", "echo `whoami`", nil, true},
		{"variable", "echo $HOME", nil, true},
		{"newline", "echo hi\necho bye", nil, true},
		{"unbalanced", "echo 'unterminated", nil, true},
		{"empty", "   ", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseShellArgv(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got argv=%v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}
