// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package proc

import (
	"context"
	"io"
	"os/exec"
	"sync"
	"testing"

	"github.com/containerd/console"
	"github.com/containerd/containerd/v2/pkg/stdio"
	runc "github.com/containerd/go-runc"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
)

// fakePlatform is a no-op stdio.Platform.
type fakePlatform struct{}

func (fakePlatform) CopyConsole(ctx context.Context, con console.Console, id, stdin, stdout, stderr string, wg *sync.WaitGroup) (console.Console, error) {
	return con, nil
}

func (fakePlatform) ShutdownConsole(context.Context, console.Console) error { return nil }

func (fakePlatform) Close() error { return nil }

// closerIO records whether it was closed. The embedded interface is nil; only
// the methods below are called.
type closerIO struct {
	runc.IO
	closed bool
}

func (c *closerIO) Close() error {
	c.closed = true
	return nil
}

func (c *closerIO) Set(*exec.Cmd) {}

// TestCreatedStateStartFailureWithoutIO verifies that a failed start does not
// panic when p.io is nil, as Init.Create leaves it for a terminal.
func TestCreatedStateStartFailureWithoutIO(t *testing.T) {
	p := New("id", &runsccmd.Runsc{Command: "/nonexistent-runsc"}, stdio.Stdio{Terminal: true})
	p.Platform = fakePlatform{}
	p.Sandbox = false

	if err := p.Start(t.Context()); err == nil {
		t.Fatal("Start() succeeded, want error")
	}
	if _, ok := p.initState.(*stoppedState); !ok {
		t.Errorf("initState = %T, want *stoppedState", p.initState)
	}
	if got := p.ExitStatus(); got != InternalErrorCode {
		t.Errorf("ExitStatus() = %d, want %d", got, InternalErrorCode)
	}
}

// TestCreatedStateStartFailureClosesIO verifies that the failure path still
// closes the IO when it exists.
func TestCreatedStateStartFailureClosesIO(t *testing.T) {
	p := New("id", &runsccmd.Runsc{Command: "/nonexistent-runsc"}, stdio.Stdio{})
	p.Platform = fakePlatform{}
	p.Sandbox = false
	cio := &closerIO{}
	p.io = cio

	if err := p.Start(t.Context()); err == nil {
		t.Fatal("Start() succeeded, want error")
	}
	if !cio.closed {
		t.Error("process IO was not closed on start failure")
	}
	if _, ok := p.initState.(*stoppedState); !ok {
		t.Errorf("initState = %T, want *stoppedState", p.initState)
	}
}

// TestCreatedStateStartFailureSandbox verifies that a sandbox is left in the
// created state on start failure, so that it can still be deleted.
func TestCreatedStateStartFailureSandbox(t *testing.T) {
	p := New("id", &runsccmd.Runsc{Command: "/nonexistent-runsc"}, stdio.Stdio{Terminal: true})
	p.Platform = fakePlatform{}
	p.Sandbox = true

	if err := p.Start(t.Context()); err == nil {
		t.Fatal("Start() succeeded, want error")
	}
	if _, ok := p.initState.(*createdState); !ok {
		t.Errorf("initState = %T, want *createdState", p.initState)
	}
}

type testPlatform struct {
	shutdownCalls int
}

func (*testPlatform) CopyConsole(context.Context, console.Console, string, string, string, string, *sync.WaitGroup) (console.Console, error) {
	return nil, nil
}

func (p *testPlatform) ShutdownConsole(context.Context, console.Console) error {
	p.shutdownCalls++
	return nil
}

func (*testPlatform) Close() error {
	return nil
}

type testIO struct {
	closeCalls int
}

func (i *testIO) Close() error {
	i.closeCalls++
	return nil
}

func (*testIO) Stdin() io.WriteCloser {
	return nil
}

func (*testIO) Stdout() io.ReadCloser {
	return nil
}

func (*testIO) Stderr() io.ReadCloser {
	return nil
}

func (*testIO) Set(*exec.Cmd) {}

func newCreatedTestInit(testIO *testIO) (*Init, *testPlatform, *createdState) {
	platform := &testPlatform{}
	p := &Init{
		Platform:  platform,
		Sandbox:   false,
		waitBlock: make(chan struct{}),
	}
	if testIO != nil {
		p.io = testIO
	}
	state := &createdState{p: p}
	p.initState = state
	return p, platform, state
}

func TestCreatedStateKillCleanupSignals(t *testing.T) {
	// Cleanup signals should force-stop Created tasks with or without shim IO.
	for _, tc := range []struct {
		name      string
		sig       unix.Signal
		withIO    bool
		wantClose int
	}{
		{
			name:   "sigterm without io",
			sig:    unix.SIGTERM,
			withIO: false,
		},
		{
			name:      "sigkill with io",
			sig:       unix.SIGKILL,
			withIO:    true,
			wantClose: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Only attach test IO for the cases that should exercise Close().
			var ioObj *testIO
			if tc.withIO {
				ioObj = &testIO{}
			}
			p, platform, state := newCreatedTestInit(ioObj)

			// Verify that forceStop() marks the init as exited and notifies waiters.
			if err := state.Kill(context.Background(), uint32(tc.sig), false); err != nil {
				t.Fatalf("Kill(%v): %v", tc.sig, err)
			}
			if got, want := p.ExitStatus(), InternalErrorCode; got != want {
				t.Fatalf("ExitStatus() = %d, want %d", got, want)
			}
			if p.ExitedAt().IsZero() {
				t.Fatal("ExitedAt() was not set")
			}
			if got, err := p.Status(context.Background()); err != nil {
				t.Fatalf("Status(): %v", err)
			} else if got != statusStopped {
				t.Fatalf("Status() = %q, want %q", got, statusStopped)
			}
			select {
			case <-p.waitBlock:
			default:
				t.Fatal("waitBlock was not closed")
			}
			if got, want := platform.shutdownCalls, 1; got != want {
				t.Fatalf("ShutdownConsole() calls = %d, want %d", got, want)
			}
			if ioObj != nil {
				if got, want := ioObj.closeCalls, tc.wantClose; got != want {
					t.Fatalf("io.Close() calls = %d, want %d", got, want)
				}
			}
		})
	}
}
