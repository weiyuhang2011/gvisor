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

// Package nvprofiling defines the messages that nvproxy exchanges with
// runsc-nvprofiler over a private SOCK_SEQPACKET connection.
//
// Each request carries, as SCM_RIGHTS, the host nvidiactl files that
// runsc-nvprofiler must issue its driver calls through: the file of the
// client that owns the new object, followed by the file of the target client
// for a targeted OpProfile. runsc-nvprofiler closes them before it replies.
package nvprofiling

import "encoding/binary"

// Request operations.
const (
	// OpProfile allocates MAXWELL_PROFILER_DEVICE Object under the subdevice
	// Parent of client Root. If TargetRoot is not zero, the profiler targets
	// context TargetContext of client TargetRoot.
	OpProfile uint32 = iota + 1

	// OpLockBoost locks the clocks of the GPU of subdevice Parent of client
	// Root to boost on behalf of the profiler arbitration client.
	OpLockBoost
)

// RequestSize is the encoded size of a Request.
const RequestSize = 24

// ReplySize is the encoded size of a Reply.
const ReplySize = 8

// MaxFiles is the largest number of files that accompany a request.
const MaxFiles = 2

// Request is a fixed-size request. Fields that an operation does not use
// must be zero.
type Request struct {
	Op            uint32
	Root          uint32
	Parent        uint32
	Object        uint32
	TargetRoot    uint32
	TargetContext uint32
}

// Files returns the number of files that must accompany r.
func (r Request) Files() int {
	if r.Op == OpProfile && r.TargetRoot != 0 {
		return 2
	}
	return 1
}

// Encode returns the little-endian encoding of r.
func (r Request) Encode() [RequestSize]byte {
	var b [RequestSize]byte
	for i, v := range [...]uint32{r.Op, r.Root, r.Parent, r.Object, r.TargetRoot, r.TargetContext} {
		binary.LittleEndian.PutUint32(b[4*i:], v)
	}
	return b
}

// DecodeRequest decodes a Request. It returns false if b has the wrong size.
func DecodeRequest(b []byte) (Request, bool) {
	if len(b) != RequestSize {
		return Request{}, false
	}
	u := func(i int) uint32 { return binary.LittleEndian.Uint32(b[4*i:]) }
	return Request{Op: u(0), Root: u(1), Parent: u(2), Object: u(3), TargetRoot: u(4), TargetContext: u(5)}, true
}

// Reply is the answer of runsc-nvprofiler to a Request.
type Reply struct {
	// Status is the driver's status, or an NV_ERR_* status from
	// runsc-nvprofiler for a request that it did not pass to the driver.
	Status uint32

	// Handle is the new object for a successful OpProfile.
	Handle uint32
}

// Encode returns the little-endian encoding of r.
func (r Reply) Encode() [ReplySize]byte {
	var b [ReplySize]byte
	binary.LittleEndian.PutUint32(b[0:], r.Status)
	binary.LittleEndian.PutUint32(b[4:], r.Handle)
	return b
}

// DecodeReply decodes a Reply. It returns false if b has the wrong size.
func DecodeReply(b []byte) (Reply, bool) {
	if len(b) != ReplySize {
		return Reply{}, false
	}
	return Reply{Status: binary.LittleEndian.Uint32(b[0:]), Handle: binary.LittleEndian.Uint32(b[4:])}, true
}
