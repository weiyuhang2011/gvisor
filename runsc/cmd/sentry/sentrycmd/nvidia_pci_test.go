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
	"testing"

	"gvisor.dev/gvisor/pkg/pcisysfs"
)

// NVIDIA display and switch functions are selected without other devices.
func TestIsNVIDIAAccelerator(t *testing.T) {
	for _, tc := range []struct {
		name string
		dev  pcisysfs.Device
		want bool
	}{
		{name: "VGA controller", dev: pcisysfs.Device{Vendor: "0x10de", Class: "0x030000"}, want: true},
		{name: "3D controller", dev: pcisysfs.Device{Vendor: "0x10de", Class: "0x030200"}, want: true},
		{name: "other bridge", dev: pcisysfs.Device{Vendor: "0x10de", Class: "0x068000"}, want: true},
		{name: "other NVIDIA device", dev: pcisysfs.Device{Vendor: "0x10de", Class: "0x020000"}},
		{name: "other vendor", dev: pcisysfs.Device{Vendor: "0x1234", Class: "0x030200"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isNVIDIAAccelerator(tc.dev); got != tc.want {
				t.Errorf("isNVIDIAAccelerator(%+v) = %t, want %t", tc.dev, got, tc.want)
			}
		})
	}
}
