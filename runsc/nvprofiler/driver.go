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
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
)

// hostDriver makes driver calls on host nvidiactl files.
type hostDriver struct{}

// isControlFile implements driver.isControlFile.
func (hostDriver) isControlFile(fd int) bool {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false
	}
	return st.Mode&unix.S_IFMT == unix.S_IFCHR &&
		unix.Major(st.Rdev) == nvgpu.NV_MAJOR_DEVICE_NUMBER &&
		unix.Minor(st.Rdev) == nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE
}

// checkClient implements driver.checkClient with a read-only query that
// fails unless client is reachable through fd.
func (hostDriver) checkClient(fd int, client uint32) uint32 {
	var ids [32]uint32 // NV0000_CTRL_GPU_GET_ATTACHED_IDS_PARAMS
	return rmControl(fd, client, client, nvgpu.NV0000_CTRL_CMD_GPU_GET_ATTACHED_IDS, &ids)
}

// allocProfiler implements driver.allocProfiler.
func (hostDriver) allocProfiler(fd int, root, parent, object, targetRoot, targetContext uint32) (uint32, uint32) {
	params := nvgpu.NVB2CC_ALLOC_PARAMETERS{
		HClientTarget:  nvgpu.Handle{Val: targetRoot},
		HContextTarget: nvgpu.Handle{Val: targetContext},
	}
	return rmAlloc(fd, root, parent, object, nvgpu.MAXWELL_PROFILER_DEVICE, &params)
}

// lockBoost implements driver.lockBoost. runsc-nvprofiler builds the
// parameters itself, so it can only ever lock the profiler client to boost.
func (hostDriver) lockBoost(fd int, root, subdevice uint32) uint32 {
	params := nvgpu.NV2080_CTRL_PERF_RATED_TDP_CONTROL_PARAMS_V560{
		Client:      nvgpu.NV2080_CTRL_PERF_RATED_TDP_CLIENT_PROFILE,
		Input:       nvgpu.NV2080_CTRL_PERF_RATED_TDP_ACTION_FORCE_LOCK,
		VPstateType: nvgpu.NV2080_CTRL_PERF_VPSTATE_TURBO_BOOST,
	}
	return rmControl(fd, root, subdevice, nvgpu.NV2080_CTRL_CMD_PERF_RATED_TDP_SET_CONTROL, &params)
}
