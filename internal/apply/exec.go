package apply

import (
	"bytes"
	"context"
	"os/exec"
	"time"
)

// OSRunner runs commands for real, with a timeout so a hung systemctl or check
// cannot wedge an apply.
type OSRunner struct {
	Timeout time.Duration
}

// NewOSRunner returns a runner with a sensible timeout.
func NewOSRunner() *OSRunner { return &OSRunner{Timeout: 30 * time.Second} }

func (r *OSRunner) run(stdin []byte, name string, args ...string) ([]byte, error) {
	to := r.Timeout
	if to <= 0 {
		to = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	// Bound the wait for grandchildren that keep the output pipe open after
	// the process itself was killed on timeout.
	cmd.WaitDelay = 5 * time.Second
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

func (r *OSRunner) Run(name string, args ...string) ([]byte, error) {
	return r.run(nil, name, args...)
}

func (r *OSRunner) RunStdin(stdin []byte, name string, args ...string) ([]byte, error) {
	return r.run(stdin, name, args...)
}
