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

// Package pcisysfs snapshots the read-only PCI topology exposed by Linux sysfs.
// It contains only generic PCI closure, validation, and serialization logic;
// callers own device-selection policy and virtual rendering.
package pcisysfs

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Path is the location inside the sandbox chroot where the serialized PCI
// snapshot is stored between the pre-pivot and sentry boot stages.
const Path = "/var/lib/gvisor/pci_sysfs.json"

// Device contains the metadata used by a caller to select PCI leaves.
// Path is the sysfs-relative bus path presented to the filter; filters
// normally only need BDF, Vendor, and Class. Collect only invokes the filter
// after the mandatory Vendor and Class attributes have been read.
type Device struct {
	BDF    string
	Path   string
	Vendor string
	Class  string
}

// Filter selects PCI leaves for inclusion in a snapshot.
type Filter func(Device) bool

// Node is one directory in the /sys/devices/pci... hierarchy.
type Node struct {
	// Path is relative to /sys, for example
	// "devices/pci0000:07/0000:07:01.0/0000:0c:00.0".
	Path string `json:"path"`
	// Attrs contains static attribute files, including their original trailing
	// newlines.
	Attrs map[string]string `json:"attrs"`
}

// Snapshot is a validated, host-independent PCI sysfs tree description.
type Snapshot struct {
	Nodes []Node `json:"nodes"`
}

var (
	safeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:+-]*$`)
	bdfRE    = regexp.MustCompile(`^[0-9a-f]{4,}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
	rootRE   = regexp.MustCompile(`^pci[0-9a-f]{4,}:[0-9a-f]{2}$`)
)

// SafeName reports whether name is safe to use as a sysfs path component.
func SafeName(name string) bool {
	return safeName.MatchString(name)
}

// IsBDF reports whether name is a PCI function directory name.
func IsBDF(name string) bool {
	return bdfRE.MatchString(name)
}

// Validate checks that all snapshot paths and attribute names are safe and
// that no directory is represented more than once.
func (s *Snapshot) Validate() error {
	if s == nil {
		return errors.New("nil PCI sysfs snapshot")
	}
	seen := make(map[string]struct{}, len(s.Nodes))
	for _, node := range s.Nodes {
		if err := validatePath(node.Path); err != nil {
			return err
		}
		if _, ok := seen[node.Path]; ok {
			return fmt.Errorf("duplicate PCI sysfs path %q", node.Path)
		}
		seen[node.Path] = struct{}{}
		for name := range node.Attrs {
			if !SafeName(name) {
				return fmt.Errorf("unsafe PCI attribute name %q at %q", name, node.Path)
			}
		}
	}
	return nil
}

func validatePath(p string) error {
	parts := strings.Split(p, "/")
	if len(parts) < 2 || parts[0] != "devices" {
		return fmt.Errorf("PCI sysfs path %q is not under devices/", p)
	}
	if !rootRE.MatchString(parts[1]) {
		return fmt.Errorf("PCI sysfs path %q has invalid root complex %q", p, parts[1])
	}
	for _, part := range parts {
		if !SafeName(part) {
			return fmt.Errorf("PCI sysfs path %q contains unsafe component %q", p, part)
		}
	}
	for _, part := range parts[2:] {
		if !IsBDF(part) {
			return fmt.Errorf("PCI sysfs path %q contains non-PCI component %q", p, part)
		}
	}
	return nil
}

// Save serializes the snapshot to dst, creating parent directories.
func (s *Snapshot) Save(dst string) error {
	if err := s.Validate(); err != nil {
		return fmt.Errorf("validating PCI sysfs snapshot: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return fmt.Errorf("creating %q: %w", filepath.Dir(dst), err)
	}
	b, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("marshaling PCI sysfs snapshot: %w", err)
	}
	return os.WriteFile(dst, b, 0644)
}

// Load deserializes a snapshot from src. It returns (nil, nil) if src does
// not exist.
func Load(src string) (*Snapshot, error) {
	b, err := os.ReadFile(src)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("unmarshaling PCI sysfs snapshot %q: %w", src, err)
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("validating PCI sysfs snapshot %q: %w", src, err)
	}
	return &s, nil
}
