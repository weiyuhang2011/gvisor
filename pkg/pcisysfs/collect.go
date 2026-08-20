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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// staticAttrNames is the read-only PCI attribute set needed by topology
// consumers. Changes to this allowlist should be reviewed for applicability
// to the generic PCI snapshot.
var staticAttrNames = []string{
	"class", "vendor", "device", "subsystem_vendor", "subsystem_device",
	"revision", "numa_node", "local_cpus", "local_cpulist",
	"max_link_speed", "max_link_width", "current_link_speed",
	"current_link_width", "modalias", "uevent", "resource",
}

// Collect scans host PCI sysfs and snapshots leaves selected by filter and all
// of their PCI ancestors. The filter is evaluated before realpath resolution
// for unselected devices, minimizing host sysfs reads.
func Collect(sysRoot string, filter Filter) (*Snapshot, error) {
	if filter == nil {
		return nil, errors.New("nil PCI sysfs filter")
	}
	busDir := path.Join(sysRoot, "bus/pci/devices")
	ents, err := os.ReadDir(busDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading %q: %w", busDir, err)
	}

	paths := make(map[string]struct{})
	for _, ent := range ents {
		if !IsBDF(ent.Name()) {
			continue
		}
		// This scans unrelated host PCI devices, so a device that vanishes
		// mid-scan (absent selection metadata) is skipped rather than failing
		// collection; other read errors are still surfaced.
		class, present, err := readAttr(path.Join(busDir, ent.Name(), "class"))
		if err != nil {
			return nil, fmt.Errorf("reading class of PCI device %q: %w", ent.Name(), err)
		}
		if !present {
			continue
		}
		vendor, present, err := readAttr(path.Join(busDir, ent.Name(), "vendor"))
		if err != nil {
			return nil, fmt.Errorf("reading vendor of PCI device %q: %w", ent.Name(), err)
		}
		if !present {
			continue
		}
		meta := Device{
			BDF:    ent.Name(),
			Path:   path.Join("bus/pci/devices", ent.Name()),
			Vendor: strings.ToLower(strings.TrimSpace(vendor)),
			Class:  strings.ToLower(strings.TrimSpace(class)),
		}
		if !filter(meta) {
			continue
		}
		leaf, err := relRealpath(sysRoot, path.Join(busDir, ent.Name()))
		if err != nil {
			return nil, fmt.Errorf("resolving PCI device %q: %w", ent.Name(), err)
		}
		if err := addWithAncestors(paths, leaf); err != nil {
			return nil, fmt.Errorf("PCI device %q: %w", ent.Name(), err)
		}
	}
	if len(paths) == 0 {
		return nil, nil
	}

	s := &Snapshot{Nodes: make([]Node, 0, len(paths))}
	for p := range paths {
		attrs, err := readAttrs(path.Join(sysRoot, p), staticAttrNames)
		if err != nil {
			return nil, fmt.Errorf("PCI node %q: %w", p, err)
		}
		s.Nodes = append(s.Nodes, Node{Path: p, Attrs: attrs})
	}
	sort.Slice(s.Nodes, func(i, j int) bool { return s.Nodes[i].Path < s.Nodes[j].Path })
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return s, nil
}

func addWithAncestors(paths map[string]struct{}, leaf string) error {
	if !strings.HasPrefix(leaf, "devices/pci") {
		return fmt.Errorf("path %q is not under devices/pci", leaf)
	}
	for p := leaf; ; p = path.Dir(p) {
		base := path.Base(p)
		switch {
		case IsBDF(base):
			paths[p] = struct{}{}
		case rootRE.MatchString(base):
			paths[p] = struct{}{}
			return nil
		default:
			return fmt.Errorf("unexpected component %q in path %q", base, leaf)
		}
	}
}

func relRealpath(sysRoot, p string) (string, error) {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(sysRoot, r)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%q resolves outside %q", p, sysRoot)
	}
	return filepath.ToSlash(rel), nil
}

func readAttr(p string) (string, bool, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	return string(b), true, nil
}

func readAttrs(dir string, names []string) (map[string]string, error) {
	attrs := make(map[string]string)
	for _, name := range names {
		content, present, err := readAttr(path.Join(dir, name))
		if err != nil {
			return nil, err
		}
		if present {
			attrs[name] = content
		}
	}
	return attrs, nil
}
