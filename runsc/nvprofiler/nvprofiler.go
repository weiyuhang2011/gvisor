// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package nvprofiler implements runsc-nvprofiler, which lets one sandbox use
// NVIDIA GPU performance counters while the host restricts them to
// administrators (RmProfilingAdminOnly=1).
//
// The driver accepts a profiler allocation, and a lock of the GPU to boost
// clocks, from a non-administrator that holds CAP_PERFMON. The Sentry does
// not hold it. runsc-nvprofiler does, and makes just these two calls for the
// sandbox, through nvidiactl files that the Sentry passes with each request.
// The driver checks the caller's capabilities at each call, while it binds
// clients to the file that created them, so runsc-nvprofiler can only reach
// clients of files that the sandbox already holds.
package nvprofiler

import (
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvprofiling"
)

// driver is the part of the NVIDIA driver interface that Serve uses.
type driver interface {
	// isControlFile reports whether fd is an open nvidiactl file.
	isControlFile(fd int) bool

	// checkClient returns NV_OK if client is reachable through fd.
	checkClient(fd int, client uint32) uint32

	// allocProfiler allocates a MAXWELL_PROFILER_DEVICE through fd and
	// returns its handle and the driver's status.
	allocProfiler(fd int, root, parent, object, targetRoot, targetContext uint32) (uint32, uint32)

	// lockBoost locks the GPU of subdevice to boost clocks through fd and
	// returns the driver's status.
	lockBoost(fd int, root, subdevice uint32) uint32
}

// Serve answers requests on conn until the sandbox closes the connection.
func Serve(conn int) error {
	return serve(conn, hostDriver{})
}

func serve(conn int, d driver) error {
	msg := make([]byte, nvprofiling.RequestSize)
	oob := make([]byte, unix.CmsgSpace(4*nvprofiling.MaxFiles))
	for {
		n, oobn, flags, _, err := unix.Recvmsg(conn, msg, oob, unix.MSG_CMSG_CLOEXEC)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("receiving request: %w", err)
		}
		if n == 0 && oobn == 0 {
			return nil
		}
		reply := handle(d, msg[:n], flags, oob[:oobn]).Encode()
		for {
			_, err = unix.SendmsgN(conn, reply[:], nil, nil, unix.MSG_NOSIGNAL)
			if err != unix.EINTR {
				break
			}
		}
		if err != nil {
			return fmt.Errorf("sending reply: %w", err)
		}
	}
}

// handle runs one request. It closes the received files before it returns,
// so that the sandbox knows from the reply that runsc-nvprofiler no longer
// holds them.
func handle(d driver, msg []byte, flags int, oob []byte) nvprofiling.Reply {
	fds, err := receivedFiles(oob)
	defer func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	}()
	invalid := nvprofiling.Reply{Status: nvgpu.NV_ERR_INVALID_ARGUMENT}
	if err != nil || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return invalid
	}
	r, ok := nvprofiling.DecodeRequest(msg)
	if !ok || len(fds) != r.Files() {
		return invalid
	}
	for _, fd := range fds {
		if !d.isControlFile(fd) {
			return invalid
		}
	}
	switch r.Op {
	case nvprofiling.OpProfile:
		if r.Root == 0 || r.Parent == 0 || (r.TargetRoot == 0) != (r.TargetContext == 0) {
			return invalid
		}
		if r.TargetRoot != 0 {
			if status := d.checkClient(fds[1], r.TargetRoot); status != nvgpu.NV_OK {
				return nvprofiling.Reply{Status: status}
			}
		}
		h, status := d.allocProfiler(fds[0], r.Root, r.Parent, r.Object, r.TargetRoot, r.TargetContext)
		return nvprofiling.Reply{Status: status, Handle: h}
	case nvprofiling.OpLockBoost:
		if r.Root == 0 || r.Parent == 0 || r.Object != 0 || r.TargetRoot != 0 || r.TargetContext != 0 {
			return invalid
		}
		return nvprofiling.Reply{Status: d.lockBoost(fds[0], r.Root, r.Parent)}
	default:
		return invalid
	}
}

// receivedFiles returns the files passed with a request. On error, it still
// returns the files it found, so that the caller closes them.
func receivedFiles(oob []byte) ([]int, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	var fds []int
	for i := range msgs {
		got, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			return fds, err
		}
		fds = append(fds, got...)
	}
	return fds, nil
}
