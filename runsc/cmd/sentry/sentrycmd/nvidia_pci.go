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

package sentrycmd

import (
	"fmt"
	"path/filepath"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/pcisysfs"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

func isNVIDIAAccelerator(dev pcisysfs.Device) bool {
	if dev.Vendor != "0x10de" {
		return false
	}
	return strings.HasPrefix(dev.Class, "0x0300") ||
		strings.HasPrefix(dev.Class, "0x0302") ||
		strings.HasPrefix(dev.Class, "0x0680")
}

// nvidiaPCISysfsUpdateChroot snapshots NVIDIA PCI topology before pivot_root.
// An existing RDMA snapshot already includes GPUs; otherwise collect the host
// NVIDIA vendor/class closure. Mapping device minors or UUIDs back to BDFs is
// not stable across hooks, MIG, and pod-level sandboxes, so /dev and NVIDIA
// runtime visibility remain responsible for device allocation.
func nvidiaPCISysfsUpdateChroot(chroot string, spec *specs.Spec, conf *config.Config, rdmaSnapshotPresent bool) error {
	if !specutils.NVProxyEnabled(spec, conf) || rdmaSnapshotPresent {
		return nil
	}
	snap, err := pcisysfs.Collect("/sys", isNVIDIAAccelerator)
	if err != nil {
		return fmt.Errorf("collecting NVIDIA PCI sysfs snapshot: %w", err)
	}
	if snap == nil {
		return nil
	}
	if err := snap.Save(filepath.Join(chroot, pcisysfs.Path)); err != nil {
		return fmt.Errorf("saving NVIDIA PCI sysfs snapshot: %w", err)
	}
	return nil
}
