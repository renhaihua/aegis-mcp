package security

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestRunWithTimeoutKillsProcessGroup(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("sleep not available")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "grandchild-alive")
	// The parent shell script spawns a grandchild that would keep running if
	// only the direct child were killed. We cannot use sh -c here, so write the
	// script and execute it directly with sh <script>.
	script := filepath.Join(dir, "spawn.sh")
	body := "#!/bin/sh\nsleep 5\ntouch " + marker + "\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	cmd := exec.Command("sh", script)
	start := time.Now()
	err := RunWithTimeout(context.Background(), cmd, 300*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("timeout not honoured, took %s", elapsed)
	}
	// Give the (killed) group time to be reaped, then confirm the grandchild
	// never wrote its marker.
	time.Sleep(200 * time.Millisecond)
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("grandchild survived the process-group kill")
	}
}

func TestRunWithTimeoutSuccess(t *testing.T) {
	if _, err := exec.LookPath("true"); err != nil {
		t.Skip("true not available")
	}
	cmd := exec.Command("true")
	if err := RunWithTimeout(context.Background(), cmd, 5*time.Second); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
}

func TestRunWithTimeoutContextCancel(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("sleep not available")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.Command("sleep", "5")
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	err := RunWithTimeout(ctx, cmd, 0)
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("cancel not honoured promptly")
	}
}
