package security

import (
	"context"
	"os"
	"os/exec"
	"time"
)

// ConfigureProcessGroup arranges for the child process to be started in its own
// process group and for the whole group to be killed when ctx is cancelled.
//
// Without this, cancelling an exec.CommandContext only signals the direct child;
// a build tool that forks (mvn -> java, npm -> node, sh -> children) leaves
// grandchildren running and the caller blocks on inherited stdout/stderr pipes
// until those grandchildren exit. Killing the group is what actually bounds the
// wall-clock time of a timed-out build or deploy.
func ConfigureProcessGroup(cmd *exec.Cmd) {
	configureProcessGroup(cmd)
}

// KillProcessGroup force-kills the process group led by cmd, if it was started
// with ConfigureProcessGroup. It is safe to call after the process has exited.
func KillProcessGroup(cmd *exec.Cmd) {
	killProcessGroup(cmd)
}

// RunWithTimeout starts cmd, waits for it, and kills the entire process group if
// ctx is cancelled or timeout elapses. It returns os.ErrDeadlineExceeded when the
// timeout fires (callers distinguish that from a genuine non-zero exit).
//
// cmd must be built with exec.Command, not exec.CommandContext: CommandContext
// would kill only the direct child, defeating the process-group guarantee.
func RunWithTimeout(ctx context.Context, cmd *exec.Cmd, timeout time.Duration) error {
	ConfigureProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	var timer *time.Timer
	var timeoutCh <-chan time.Time
	if timeout > 0 {
		timer = time.NewTimer(timeout)
		defer timer.Stop()
		timeoutCh = timer.C
	}

	select {
	case err := <-waitCh:
		return err
	case <-timeoutCh:
		KillProcessGroup(cmd)
		<-waitCh
		return os.ErrDeadlineExceeded
	case <-ctx.Done():
		KillProcessGroup(cmd)
		<-waitCh
		return ctx.Err()
	}
}
