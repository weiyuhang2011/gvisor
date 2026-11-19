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

package nvproxy

import (
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvprofiling"
)

// ProfilingClient is a private SOCK_SEQPACKET connection to the
// runsc-nvprofiler of this sandbox. While the host restricts profiling to
// administrators, the driver requires CAP_PERFMON, which runsc-nvprofiler
// holds and the Sentry does not, to allocate MAXWELL_PROFILER_DEVICE and to
// lock GPU clocks to boost.
type ProfilingClient struct {
	// turn serializes requests on the connection.
	turn chan struct{}

	// fd is the connection, or -1 once it is closed. It is protected by
	// turn.
	fd int

	// saving is true while the sandbox is being saved, when requests fail
	// without reaching runsc-nvprofiler. It is protected by turn.
	saving bool
}

// NewProfilingClient takes ownership of fd.
func NewProfilingClient(fd int) *ProfilingClient {
	return &ProfilingClient{fd: fd, turn: make(chan struct{}, 1)}
}

// Close closes the connection. runsc-nvprofiler exits when it reads EOF.
func (p *ProfilingClient) Close() {
	p.turn <- struct{}{}
	p.closeLocked()
	<-p.turn
}

func (p *ProfilingClient) closeLocked() {
	if p.fd >= 0 {
		unix.Close(p.fd)
		p.fd = -1
	}
}

// setSaving sets p.saving once the request in progress, if any, ends.
func (p *ProfilingClient) setSaving(saving bool) {
	p.turn <- struct{}{}
	p.saving = saving
	<-p.turn
}

// profilingTimeout bounds each request, including the time it waits for the
// connection, since callers may hold RM client locks.
var profilingTimeout = 10 * time.Second

// waitProfilingIO retries op until it stops returning EAGAIN, polling fd for
// events in between. EINTR never extends the deadline.
func waitProfilingIO(fd int, events int16, deadline time.Time, op func() error) error {
	for {
		if !time.Now().Before(deadline) {
			return unix.ETIMEDOUT
		}
		switch err := op(); err {
		case unix.EINTR:
			continue
		case unix.EAGAIN:
			left := time.Until(deadline)
			if left <= 0 {
				return unix.ETIMEDOUT
			}
			timeout := unix.NsecToTimespec(int64(left))
			n, err := unix.Ppoll([]unix.PollFd{{Fd: int32(fd), Events: events}}, &timeout, nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return err
			}
			if n == 0 {
				return unix.ETIMEDOUT
			}
		default:
			return err
		}
	}
}

func (p *ProfilingClient) acquire(deadline time.Time) bool {
	select {
	case p.turn <- struct{}{}:
		return true
	default:
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case p.turn <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

// call sends r with hostFDs and returns the reply of runsc-nvprofiler. sent
// reports whether r reached the connection: if it did and err is not nil,
// runsc-nvprofiler may still hold the files.
func (p *ProfilingClient) call(r nvprofiling.Request, hostFDs []int) (reply nvprofiling.Reply, sent bool, err error) {
	deadline := time.Now().Add(profilingTimeout)
	if !p.acquire(deadline) {
		return reply, false, unix.ETIMEDOUT
	}
	defer func() { <-p.turn }()
	if p.saving {
		return reply, false, unix.EBUSY
	}
	if p.fd < 0 {
		return reply, false, unix.EIO
	}
	reply, sent, err = p.exchange(r, hostFDs, deadline)
	if err != nil && (sent || err != unix.ETIMEDOUT) {
		// A late reply would otherwise answer the next request.
		p.closeLocked()
	}
	return reply, sent, err
}

// exchange sends one request on the exclusively held connection. The flags
// are the ones that the Sentry's seccomp filters allow.
func (p *ProfilingClient) exchange(r nvprofiling.Request, hostFDs []int, deadline time.Time) (reply nvprofiling.Reply, sent bool, err error) {
	msg := r.Encode()
	rights := unix.UnixRights(hostFDs...)
	err = waitProfilingIO(p.fd, unix.POLLOUT, deadline, func() error {
		n, err := unix.SendmsgN(p.fd, msg[:], rights, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
		if err != nil {
			return err
		}
		sent = true
		if n != len(msg) {
			return unix.EIO
		}
		return nil
	})
	if err != nil {
		return reply, sent, err
	}
	var buf [nvprofiling.ReplySize]byte
	oob := make([]byte, unix.CmsgSpace(4))
	var n, oobn, flags int
	err = waitProfilingIO(p.fd, unix.POLLIN, deadline, func() error {
		var err error
		n, oobn, flags, _, err = unix.Recvmsg(p.fd, buf[:], oob, unix.MSG_DONTWAIT|unix.MSG_TRUNC)
		return err
	})
	if err != nil {
		return reply, sent, err
	}
	if oobn != 0 || flags&unix.MSG_CTRUNC != 0 {
		closeRights(oob[:oobn])
		return reply, sent, unix.EIO
	}
	if n == 0 {
		// runsc-nvprofiler exited.
		return reply, sent, unix.ECONNRESET
	}
	reply, ok := nvprofiling.DecodeReply(buf[:min(n, len(buf))])
	if !ok || n != len(buf) {
		return reply, sent, unix.EIO
	}
	return reply, sent, nil
}

// closeRights closes any files in an unexpected control message.
func closeRights(oob []byte) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return
	}
	for i := range msgs {
		fds, _ := unix.ParseUnixRights(&msgs[i])
		for _, fd := range fds {
			unix.Close(fd)
		}
	}
}

// heldFile is a file whose host FD is passed to runsc-nvprofiler.
type heldFile interface {
	TryIncRef() bool
	DecRef(ctx context.Context)
}

// holdFiles takes a reference on each file for the duration of a request.
// It fails if a file is already being released.
func holdFiles(ctx context.Context, files []heldFile) bool {
	for i, f := range files {
		if !f.TryIncRef() {
			for _, held := range files[:i] {
				held.DecRef(ctx)
			}
			return false
		}
	}
	return true
}

// releaseFiles drops the references that holdFiles took, unless
// runsc-nvprofiler may still hold the files. Releasing a frontendFD closes
// its host FD and unpins the memory of its clients, assuming that the driver
// frees those clients when the file closes; a copy held by runsc-nvprofiler
// keeps them alive.
// Such references are kept until the sandbox exits. It must not be called
// with nvproxy locks held, since it may release a frontendFD.
func releaseFiles(ctx context.Context, files []heldFile, sent bool, err error) {
	if err != nil && sent {
		ctx.Warningf("nvproxy: runsc-nvprofiler failed after receiving %d file(s), keeping them open: %v", len(files), err)
		return
	}
	for _, f := range files {
		f.DecRef(ctx)
	}
}

// nvprofilerAllocProfilerDevice allocates MAXWELL_PROFILER_DEVICE through
// runsc-nvprofiler, using the application's own nvidiactl files.
func nvprofilerAllocProfilerDevice(fi *frontendIoctlState, p *nvgpu.NVOS64_PARAMETERS, is64 bool) (uintptr, error) {
	if p.PRightsRequested != 0 || p.Flags != 0 || p.PAllocParms == 0 {
		return 0, rmAllocFailWithStatus(fi, p, is64, nvgpu.NV_ERR_INVALID_ARGUMENT)
	}
	var a nvgpu.NVB2CC_ALLOC_PARAMETERS
	if _, err := a.CopyIn(fi.t, addrFromP64(p.PAllocParms)); err != nil {
		return 0, err
	}
	targetRoot := a.HClientTarget
	if targetRoot.Val == 0 {
		targetRoot = p.HRoot
	}
	client, target, unlock := fi.fd.dev.nvp.getClientsWithLock(fi.ctx, p.HRoot, targetRoot)
	if client == nil {
		return 0, rmAllocFailWithStatus(fi, p, is64, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	req := nvprofiling.Request{
		Op:     nvprofiling.OpProfile,
		Root:   p.HRoot.Val,
		Parent: p.HObjectParent.Val,
		Object: p.HObjectNew.Val,
	}
	fds := []*frontendFD{fi.fd}
	if a.HClientTarget.Val != 0 {
		// The driver ignores the target context without a target client.
		req.TargetRoot = a.HClientTarget.Val
		req.TargetContext = a.HContextTarget.Val
		fds = append(fds, target.params.fd)
	}
	files := make([]heldFile, len(fds))
	hostFDs := make([]int, len(fds))
	for i, fd := range fds {
		files[i] = &fd.vfsfd
		hostFDs[i] = int(fd.hostFD)
	}
	if !holdFiles(fi.ctx, files) {
		unlock()
		return 0, rmAllocFailWithStatus(fi, p, is64, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	reply, sent, err := fi.fd.dev.nvp.profiling.call(req, hostFDs)
	if err == nil {
		p.Status = reply.Status
		if p.Status == nvgpu.NV_OK {
			p.HObjectNew.Val = reply.Handle
			addSimpleObjDepParentLocked(fi, client, p, nvgpu.RS_ACCESS_MASK{}, &a)
		}
	}
	unlock()
	releaseFiles(fi.ctx, files, sent, err)
	if err != nil {
		fi.ctx.Warningf("nvproxy: profiler allocation through runsc-nvprofiler failed: %v", err)
		return 0, rmAllocFailWithStatus(fi, p, is64, nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS)
	}
	out := nvgpu.GetRmAllocParamObj(is64)
	out.FromOS64(*p)
	_, err = out.CopyOut(fi.t, fi.ioctlParamsAddr)
	return 0, err
}

// nvprofilerLockBoost locks the GPU clocks to boost for the profiler client
// through runsc-nvprofiler. ratedTDPControlAllowed has already accepted the
// request.
func nvprofilerLockBoost(fi *frontendIoctlState, ioctlParams *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
	files := []heldFile{&fi.fd.vfsfd}
	if !holdFiles(fi.ctx, files) {
		return 0, frontendFailWithStatus(fi, ioctlParams, nvgpu.NV_ERR_INVALID_CLIENT)
	}
	req := nvprofiling.Request{
		Op:     nvprofiling.OpLockBoost,
		Root:   ioctlParams.HClient.Val,
		Parent: ioctlParams.HObject.Val,
	}
	reply, sent, err := fi.fd.dev.nvp.profiling.call(req, []int{int(fi.fd.hostFD)})
	releaseFiles(fi.ctx, files, sent, err)
	status := reply.Status
	if err != nil {
		fi.ctx.Warningf("nvproxy: locking GPU clocks through runsc-nvprofiler failed: %v", err)
		status = nvgpu.NV_ERR_INSUFFICIENT_PERMISSIONS
	}
	ioctlParams.SetStatus(status)
	_, err = ioctlParams.CopyOut(fi.t, fi.ioctlParamsAddr)
	return 0, err
}
