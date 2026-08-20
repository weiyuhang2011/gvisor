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

package sys

import (
	"fmt"
	"path"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/pcisysfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

// pciSnapshotDirs contains the PCI-only portions to graft into sysfs.
type pciSnapshotDirs struct {
	devices       map[string]kernfs.Inode
	classPCIBus   map[string]kernfs.Inode
	busPCIDevices map[string]kernfs.Inode
}

// pciSnapshotTree is a mutable tree used before kernfs inodes are sealed.
type pciSnapshotTree struct {
	children map[string]*pciSnapshotTree
	files    map[string]string
	symlinks map[string]string
}

func newPCISnapshotTree() *pciSnapshotTree {
	return &pciSnapshotTree{
		children: map[string]*pciSnapshotTree{},
		files:    map[string]string{},
		symlinks: map[string]string{},
	}
}

func (t *pciSnapshotTree) get(relPath string) *pciSnapshotTree {
	cur := t
	for _, part := range strings.Split(relPath, "/") {
		if part == "" {
			continue
		}
		next, ok := cur.children[part]
		if !ok {
			next = newPCISnapshotTree()
			cur.children[part] = next
		}
		cur = next
	}
	return cur
}

func (fs *filesystem) newPCISnapshotSysfs(ctx context.Context, creds *auth.Credentials, snap *pcisysfs.Snapshot) (*pciSnapshotDirs, error) {
	if snap == nil {
		return nil, fmt.Errorf("nil PCI snapshot")
	}
	if err := snap.Validate(); err != nil {
		return nil, err
	}
	root := newPCISnapshotTree()
	classPCIBus := map[string]string{}
	cores := kernel.KernelFromContext(ctx).ApplicationCores()

	for _, node := range snap.Nodes {
		d := root.get(node.Path)
		for name, value := range node.Attrs {
			d.files[name] = value
		}
		if value, ok := d.files["numa_node"]; ok && strings.TrimSpace(value) != "-1" {
			d.files["numa_node"] = "0\n"
		}
		if _, ok := d.files["local_cpus"]; ok {
			d.files["local_cpus"] = fullCPUMask(cores) + "\n"
		}
		if _, ok := d.files["local_cpulist"]; ok {
			if cores == 1 {
				d.files["local_cpulist"] = "0\n"
			} else {
				d.files["local_cpulist"] = fmt.Sprintf("0-%d\n", cores-1)
			}
		}
		if pcisysfs.IsBDF(path.Base(node.Path)) {
			depth := strings.Count(node.Path, "/") + 1
			d.symlinks["subsystem"] = strings.Repeat("../", depth) + "bus/pci"
			addPCISnapshotBus(root, node.Path, classPCIBus)
		}
	}

	devicesTree, ok := root.children["devices"]
	if !ok {
		return nil, fmt.Errorf("PCI snapshot contains no devices/ paths")
	}
	out := &pciSnapshotDirs{
		devices:       map[string]kernfs.Inode{},
		classPCIBus:   map[string]kernfs.Inode{},
		busPCIDevices: map[string]kernfs.Inode{},
	}
	for name, child := range devicesTree.children {
		out.devices[name] = fs.buildPCISnapshotDir(ctx, creds, child)
	}
	for name, target := range classPCIBus {
		out.classPCIBus[name] = kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target)
	}
	for _, node := range snap.Nodes {
		base := path.Base(node.Path)
		if pcisysfs.IsBDF(base) {
			out.busPCIDevices[base] = kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), "../../../"+node.Path)
		}
	}
	return out, nil
}

func addPCISnapshotBus(root *pciSnapshotTree, leaf string, classPCIBus map[string]string) {
	base := path.Base(leaf)
	i := strings.LastIndex(base, ":")
	if i < 0 {
		return
	}
	bus := base[:i]
	parent := path.Dir(leaf)
	root.get(parent + "/pci_bus/" + bus)
	classPCIBus[bus] = "../../" + parent + "/pci_bus/" + bus
}

func (fs *filesystem) buildPCISnapshotDir(ctx context.Context, creds *auth.Credentials, tree *pciSnapshotTree) kernfs.Inode {
	entries := map[string]kernfs.Inode{}
	for name, value := range tree.files {
		entries[name] = fs.newStaticFile(ctx, creds, defaultSysMode, value)
	}
	for name, target := range tree.symlinks {
		entries[name] = kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target)
	}
	for name, child := range tree.children {
		entries[name] = fs.buildPCISnapshotDir(ctx, creds, child)
	}
	return fs.newDir(ctx, creds, defaultSysDirMode, entries)
}
