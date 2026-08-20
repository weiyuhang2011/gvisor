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

package pcisysfs

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func writeTestFile(t *testing.T, name, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(contents), 0444); err != nil {
		t.Fatal(err)
	}
}

func addTestPCILeaf(t *testing.T, sysRoot, root, bridge, bdf, vendor, class string) {
	t.Helper()
	leaf := filepath.Join(sysRoot, "devices", root, bridge, bdf)
	if err := os.MkdirAll(leaf, 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(leaf, "vendor"), vendor+"\n")
	writeTestFile(t, filepath.Join(leaf, "class"), class+"\n")
	writeTestFile(t, filepath.Join(leaf, "numa_node"), "0\n")
	busLink := filepath.Join(sysRoot, "bus/pci/devices", bdf)
	if err := os.MkdirAll(filepath.Dir(busLink), 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join("../../../devices", root, bridge, bdf)
	if err := os.Symlink(target, busLink); err != nil {
		t.Fatal(err)
	}
}

// A selected device includes its endpoint, bridge, and root complex ancestors.
func TestCollectAncestorClosure(t *testing.T) {
	sysRoot := t.TempDir()
	addTestPCILeaf(t, sysRoot, "pci0000:00", "0000:00:01.0", "0000:01:00.0", "0x1111", "0x0200")
	snap, err := Collect(sysRoot, func(d Device) bool {
		return d.Vendor == "0x1111" && d.Class == "0x0200"
	})
	if err != nil {
		t.Fatal(err)
	}
	if snap == nil {
		t.Fatal("Collect returned nil")
	}
	var got []string
	for _, node := range snap.Nodes {
		got = append(got, node.Path)
	}
	sort.Strings(got)
	want := []string{
		"devices/pci0000:00",
		"devices/pci0000:00/0000:00:01.0",
		"devices/pci0000:00/0000:00:01.0/0000:01:00.0",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("paths = %v, want %v", got, want)
	}
}

// The caller's filter excludes unselected PCI leaves from the snapshot.
func TestCollectFilter(t *testing.T) {
	sysRoot := t.TempDir()
	addTestPCILeaf(t, sysRoot, "pci0000:00", "0000:00:01.0", "0000:01:00.0", "0x1111", "0x0200")
	addTestPCILeaf(t, sysRoot, "pci0000:00", "0000:00:02.0", "0000:02:00.0", "0x2222", "0x0108")
	snap, err := Collect(sysRoot, func(d Device) bool { return d.Vendor == "0x1111" })
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Nodes) != 3 {
		t.Fatalf("got %d nodes, want 3", len(snap.Nodes))
	}
	for _, node := range snap.Nodes {
		if filepath.Base(node.Path) == "0000:02:00.0" {
			t.Fatalf("unselected device in snapshot: %q", node.Path)
		}
	}
}

// Devices missing mandatory selection metadata are skipped before filtering.
func TestCollectSkipsMissingSelectionMetadata(t *testing.T) {
	for _, missing := range []string{"class", "vendor"} {
		t.Run(missing, func(t *testing.T) {
			sysRoot := t.TempDir()
			addTestPCILeaf(t, sysRoot, "pci0000:00", "0000:00:01.0", "0000:01:00.0", "0x1111", "0x0200")
			leaf := filepath.Join(sysRoot, "devices/pci0000:00/0000:00:01.0/0000:01:00.0")
			if err := os.Remove(filepath.Join(leaf, missing)); err != nil {
				t.Fatal(err)
			}
			filterCalled := false
			snap, err := Collect(sysRoot, func(Device) bool {
				filterCalled = true
				return true
			})
			if err != nil {
				t.Fatal(err)
			}
			if filterCalled {
				t.Fatal("filter called with incomplete selection metadata")
			}
			if snap != nil {
				t.Fatalf("Collect returned snapshot %+v, want nil", snap)
			}
		})
	}
}

// Snapshot validation rejects paths that could escape the virtual sysfs root.
func TestSnapshotValidateRejectsEscape(t *testing.T) {
	snap := &Snapshot{Nodes: []Node{{Path: "../devices/pci0000:00"}}}
	if err := snap.Validate(); err == nil {
		t.Fatal("Validate succeeded for escaping path")
	}
}

// Snapshot serialization preserves validated paths and attributes.
func TestSnapshotSaveLoad(t *testing.T) {
	snap := &Snapshot{Nodes: []Node{{
		Path:  "devices/pci0000:00",
		Attrs: map[string]string{"class": "0x060000\n"},
	}}}
	file := filepath.Join(t.TempDir(), "snapshot.json")
	if err := snap.Save(file); err != nil {
		t.Fatal(err)
	}
	got, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, snap) {
		t.Fatalf("loaded snapshot = %#v, want %#v", got, snap)
	}
}
