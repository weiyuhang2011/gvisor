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

package nvprofiler

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
)

var (
	rmAllocCmd   = uintptr(linux.IOWR(nvgpu.NV_IOCTL_MAGIC, nvgpu.NV_ESC_RM_ALLOC, uint32(unsafe.Sizeof(nvgpu.NVOS64_PARAMETERS{}))))
	rmControlCmd = uintptr(linux.IOWR(nvgpu.NV_IOCTL_MAGIC, nvgpu.NV_ESC_RM_CONTROL, uint32(unsafe.Sizeof(nvgpu.NVOS54_PARAMETERS{}))))
)

// rmAlloc issues NV_ESC_RM_ALLOC and returns the new handle and the
// driver's status.
func rmAlloc[P any](fd int, root, parent, object uint32, class nvgpu.ClassID, params *P) (uint32, uint32) {
	p := nvgpu.NVOS64_PARAMETERS{
		HRoot:         nvgpu.Handle{Val: root},
		HObjectParent: nvgpu.Handle{Val: parent},
		HObjectNew:    nvgpu.Handle{Val: object},
		HClass:        class,
		PAllocParms:   nvgpu.P64(uintptr(unsafe.Pointer(params))),
		ParamsSize:    uint32(unsafe.Sizeof(*params)),
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), rmAllocCmd, uintptr(unsafe.Pointer(&p)))
	runtime.KeepAlive(params)
	if errno != 0 {
		return 0, nvgpu.NV_ERR_INVALID_ARGUMENT
	}
	return p.HObjectNew.Val, p.Status
}

// rmControl issues NV_ESC_RM_CONTROL and returns the driver's status.
func rmControl[P any](fd int, client, object, cmd uint32, params *P) uint32 {
	p := nvgpu.NVOS54_PARAMETERS{
		HClient:    nvgpu.Handle{Val: client},
		HObject:    nvgpu.Handle{Val: object},
		Cmd:        cmd,
		Params:     nvgpu.P64(uintptr(unsafe.Pointer(params))),
		ParamsSize: uint32(unsafe.Sizeof(*params)),
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), rmControlCmd, uintptr(unsafe.Pointer(&p)))
	runtime.KeepAlive(params)
	if errno != 0 {
		return nvgpu.NV_ERR_INVALID_ARGUMENT
	}
	return p.Status
}
