package security

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateCommandPaths(t *testing.T) {
	root := t.TempDir()
	appDir := filepath.Join(root, "opt", "app")
	logDir := filepath.Join(root, "var", "log", "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pg := NewPathGuard([]string{appDir, logDir})

	allowed := []struct {
		name    string
		cmd     string
		workDir string
	}{
		{"cat allowed file", "cat " + filepath.Join(appDir, "app.log"), ""},
		{"tail allowed file", "tail -n 100 " + filepath.Join(logDir, "err.log"), ""},
		{"grep allowed file", "grep ERROR " + filepath.Join(logDir, "err.log"), ""},
		{"grep -e allowed file", "grep -e ERROR " + filepath.Join(appDir, "a.log"), ""},
		{"relative path with workdir", "cat ./app.log", appDir},
		{"systemctl service", "systemctl status demo-app", ""},
		{"ps aux", "ps aux", ""},
		{"java jar allowed", "java -jar " + filepath.Join(appDir, "app.jar"), ""},
		{"chmod allowed", "chmod +x " + filepath.Join(appDir, "run.sh"), ""},
		{"tar extract allowed", "tar -xzf " + filepath.Join(appDir, "pkg.tar.gz") + " -C " + appDir, ""},
		{"unzip allowed", "unzip " + filepath.Join(appDir, "pkg.zip") + " -d " + appDir, ""},
		{"url arg ignored", "java -Dendpoint=https://example.com/api -jar " + filepath.Join(appDir, "app.jar"), ""},
	}
	for _, tc := range allowed {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			argv, err := ParseShellArgv(tc.cmd)
			if err != nil {
				t.Fatalf("ParseShellArgv(%q): %v", tc.cmd, err)
			}
			if err := ValidateCommandPaths(argv, tc.workDir, pg); err != nil {
				t.Fatalf("expected allowed for %q, got error: %v", tc.cmd, err)
			}
		})
	}

	rejected := []struct {
		name    string
		cmd     string
		workDir string
	}{
		{"cat /etc/hosts", "cat /etc/hosts", ""},
		{"cat traversal", "cat " + filepath.Join(appDir, "..", "..", "etc", "hosts"), ""},
		{"cat tilde", "cat ~/secret", ""},
		{"tail /etc/passwd", "tail -n 50 /etc/passwd", ""},
		{"grep /etc/passwd", "grep root /etc/passwd", ""},
		{"grep -f /etc/hosts", "grep -f /etc/hosts " + filepath.Join(appDir, "a.log"), ""},
		{"tar outside source", "tar -cf " + filepath.Join(appDir, "a.tar") + " /etc/hosts", ""},
		{"tar -C outside", "tar -xzf " + filepath.Join(appDir, "a.tar") + " -C /etc", ""},
		{"tar --to-command", "tar -xf " + filepath.Join(appDir, "a.tar") + " --to-command=id", ""},
		{"find -exec", "find " + appDir + " -exec cat /etc/hosts +", ""},
		{"find -delete", "find " + appDir + " -name *.log -delete", ""},
		{"find outside", "find /etc -name passwd", ""},
		{"java jar outside", "java -jar /etc/evil.jar", ""},
		{"java -D path outside", "java -Dloader.path=/etc -jar " + filepath.Join(appDir, "app.jar"), ""},
		{"cp from outside", "cp /etc/hosts " + filepath.Join(appDir, "x"), ""},
		{"sudo cat outside", "sudo cat /etc/shadow", ""},
		{"awk system()", "awk 'BEGIN{system(\"id\")}' " + filepath.Join(appDir, "a.log"), ""},
		{"relative traversal in workdir", "cat ../../etc/passwd", appDir},
	}
	for _, tc := range rejected {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			argv, err := ParseShellArgv(tc.cmd)
			if err != nil {
				t.Fatalf("ParseShellArgv(%q): %v", tc.cmd, err)
			}
			if err := ValidateCommandPaths(argv, tc.workDir, pg); err == nil {
				t.Fatalf("expected error for %q, got nil", tc.cmd)
			}
		})
	}
}
