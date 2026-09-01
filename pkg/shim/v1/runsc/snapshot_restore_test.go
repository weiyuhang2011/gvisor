// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package runsc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/shim/v1/extension"
	"gvisor.dev/gvisor/runsc/specutils"
)

// testDirs creates temp directories for writing test image dirs and runsc
// binaries.
func testDirs(t *testing.T) (imageBase, runscBase string) {
	t.Helper()
	base := t.TempDir()
	imageBase = filepath.Join(base, "checkpoints")
	runscBase = filepath.Join(base, "runsc-versions")
	if err := os.MkdirAll(imageBase, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runscBase, 0755); err != nil {
		t.Fatal(err)
	}
	return imageBase, runscBase
}

// writeRunscBinary writes a fake runsc binary and returns its path.
func writeRunscBinary(t *testing.T, runscBase string) string {
	t.Helper()
	path := filepath.Join(runscBase, "runsc-test")
	if err := os.WriteFile(path, []byte("fake-runsc-binary-content"), 0755); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeImage writes an image dir with metadata.json and returns its path.
func writeImage(t *testing.T, imageBase, snapshotID string, md snapshotMetadata) string {
	t.Helper()
	imagePath := filepath.Join(imageBase, snapshotID)
	if err := os.MkdirAll(imagePath, 0755); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(md)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imagePath, snapshotMetadataFile), b, 0644); err != nil {
		t.Fatal(err)
	}
	return imagePath
}

func annos(snapshotID, imagePath, runscBinPath string) map[string]string {
	return map[string]string{
		annoSnapshotID:   snapshotID,
		annoRestoreMode:  restoreModeFull,
		annoImagePath:    imagePath,
		annoRunscBinPath: runscBinPath,
		annoRunscVersion: "release-x",
	}
}

// setupValid builds a fully valid snapshot and returns its annotations.
func setupValid(t *testing.T, imageBase, runscBase, snapshotID string, flags map[string]string) map[string]string {
	t.Helper()
	runscBinPath := writeRunscBinary(t, runscBase)
	imagePath := writeImage(t, imageBase, snapshotID, snapshotMetadata{
		SnapshotID:    snapshotID,
		FormatVersion: 1,
		RunscVersion:  "release-x",
		RunscFlags:    flags,
	})
	return annos(snapshotID, imagePath, runscBinPath)
}

func TestGetRestoreConfigFromAnnotation_NoSnapshot(t *testing.T) {
	// nil annotations -> cold start.
	if cfg, err := getRestoreConfigFromAnnotation(nil); cfg != nil || err != nil {
		t.Fatalf("nil annotations: got cfg=%v err=%v, want nil,nil", cfg, err)
	}
	// snapshot-id absent -> cold start.
	if cfg, err := getRestoreConfigFromAnnotation(map[string]string{"other": "x"}); cfg != nil || err != nil {
		t.Fatalf("no snapshot-id: got cfg=%v err=%v, want nil,nil", cfg, err)
	}
}

func TestGetRestoreConfigFromAnnotation_Valid(t *testing.T) {
	imageBase, runscBase := testDirs(t)
	flags := map[string]string{"platform": "systrap", "file-access": "shared"}
	a := setupValid(t, imageBase, runscBase, "snap-1", flags)

	cfg, err := getRestoreConfigFromAnnotation(a)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.FilesystemOnly {
		t.Error("FilesystemOnly should be false")
	}
	if cfg.ImagePath != a[annoImagePath] {
		t.Errorf("ImagePath=%q want %q", cfg.ImagePath, a[annoImagePath])
	}
	if cfg.RunscBinPath != a[annoRunscBinPath] {
		t.Errorf("RunscBinPath=%q want %q", cfg.RunscBinPath, a[annoRunscBinPath])
	}
	if !cfg.Background {
		t.Error("Background should be true")
	}
	if !reflect.DeepEqual(cfg.Flags, flags) {
		t.Errorf("Flags=%v want %v", cfg.Flags, flags)
	}
}

func TestGetRestoreConfigFromAnnotation_Filesystem(t *testing.T) {
	imageBase, runscBase := testDirs(t)
	flags := map[string]string{"platform": "systrap", "file-access": "shared"}
	runscBinPath := writeRunscBinary(t, runscBase)
	imagePath := writeImage(t, imageBase, "snap-fs", snapshotMetadata{
		SnapshotID:    "snap-fs",
		FormatVersion: 2,
		RunscVersion:  "release-x",
		RunscFlags:    flags,
	})
	a := annos("snap-fs", imagePath, runscBinPath)
	a[annoRestoreMode] = restoreModeFilesystem

	cfg, err := getRestoreConfigFromAnnotation(a)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.FilesystemOnly {
		t.Error("FilesystemOnly should be true")
	}
	if !reflect.DeepEqual(cfg.Flags, flags) {
		t.Errorf("Flags=%v want %v", cfg.Flags, flags)
	}
}

// TestGetRestoreConfigFromAnnotation_DefaultMode covers snapshots taken before
// restore-mode existed.
func TestGetRestoreConfigFromAnnotation_DefaultMode(t *testing.T) {
	imageBase, runscBase := testDirs(t)
	a := setupValid(t, imageBase, runscBase, "snap-legacy", map[string]string{"platform": "systrap"})
	delete(a, annoRestoreMode)

	cfg, err := getRestoreConfigFromAnnotation(a)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.FilesystemOnly {
		t.Error("absent restore-mode must resolve to full")
	}
}

func specWithContainerType(containerType string) *specs.Spec {
	if containerType == "" {
		return &specs.Spec{}
	}
	return &specs.Spec{Annotations: map[string]string{
		specutils.ContainerdContainerTypeAnnotation: containerType,
	}}
}

func TestFSRestoreConfigForCreate(t *testing.T) {
	const imagePath = "/checkpoints/snap-1"
	fsOnly := &extension.RestoreConfig{ImagePath: imagePath, FilesystemOnly: true}
	full := &extension.RestoreConfig{ImagePath: imagePath}
	rootImport := extension.FSRestoreConfig{ImagePath: imagePath, Direct: true}
	// A caller-supplied config, to check the non-filesystem paths leave it be.
	caller := extension.FSRestoreConfig{ImagePath: "/caller", Direct: false}

	for _, test := range []struct {
		name          string
		containerType string
		restoreConfig *extension.RestoreConfig
		want          extension.FSRestoreConfig
	}{
		{name: "fs root sandbox", containerType: specutils.ContainerdContainerTypeSandbox, restoreConfig: fsOnly, want: rootImport},
		// Absent container type also means root (a non-CRI create).
		{name: "fs bare spec", restoreConfig: fsOnly, want: rootImport},
		{name: "fs app container", containerType: specutils.ContainerdContainerTypeContainer, restoreConfig: fsOnly},
		{name: "full root sandbox", containerType: specutils.ContainerdContainerTypeSandbox, restoreConfig: full, want: caller},
		{name: "cold start", containerType: specutils.ContainerdContainerTypeSandbox, want: caller},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := fsRestoreConfigForCreate(specWithContainerType(test.containerType), test.restoreConfig, caller)
			if got != test.want {
				t.Fatalf("got %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestShouldConvertStartToRestore(t *testing.T) {
	full := &extension.RestoreConfig{}
	fsOnly := &extension.RestoreConfig{FilesystemOnly: true}

	for _, test := range []struct {
		name          string
		execID        string
		restoreConfig *extension.RestoreConfig
		want          bool
	}{
		{name: "full init process", restoreConfig: full, want: true},
		{name: "filesystem init process", restoreConfig: fsOnly},
		{name: "cold start"},
		{name: "full exec", execID: "exec-1", restoreConfig: full},
		{name: "filesystem exec", execID: "exec-1", restoreConfig: fsOnly},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := shouldConvertStartToRestore(test.execID, test.restoreConfig); got != test.want {
				t.Fatalf("got %v, want %v", got, test.want)
			}
		})
	}
}

func TestApplyRestoreConfigToCreateOptions(t *testing.T) {
	opts := Options{RunscConfig: map[string]string{
		"platform":    "kvm",
		"file-access": "exclusive",
	}}
	applyRestoreConfigToCreateOptions(&opts, nil)
	if got := opts.RunscConfig["platform"]; got != "kvm" {
		t.Fatalf("cold create platform=%q, want kvm", got)
	}

	frozen := map[string]string{
		"platform":    "systrap",
		"file-access": "shared",
	}
	applyRestoreConfigToCreateOptions(&opts, &extension.RestoreConfig{Flags: frozen})
	if !reflect.DeepEqual(opts.RunscConfig, frozen) {
		t.Fatalf("create flags=%v, want %v", opts.RunscConfig, frozen)
	}
	frozen["platform"] = "ptrace"
	if got := opts.RunscConfig["platform"]; got != "systrap" {
		t.Fatalf("create flags alias restore metadata: platform=%q", got)
	}
}

func TestGetRestoreConfigFromAnnotation_HardFailures(t *testing.T) {
	imageBase, runscBase := testDirs(t)

	t.Run("missing image-path", func(t *testing.T) {
		a := setupValid(t, imageBase, runscBase, "snap-mi", nil)
		delete(a, annoImagePath)
		if _, err := getRestoreConfigFromAnnotation(a); err == nil {
			t.Fatal("expected hard failure")
		}
	})
	t.Run("missing runsc-bin-path", func(t *testing.T) {
		a := setupValid(t, imageBase, runscBase, "snap-mr", nil)
		delete(a, annoRunscBinPath)
		if _, err := getRestoreConfigFromAnnotation(a); err == nil {
			t.Fatal("expected hard failure")
		}
	})
	t.Run("invalid restore-mode", func(t *testing.T) {
		a := setupValid(t, imageBase, runscBase, "snap-mode", nil)
		a[annoRestoreMode] = "invalid"
		if _, err := getRestoreConfigFromAnnotation(a); err == nil {
			t.Fatal("expected hard failure")
		}
	})
	t.Run("unsupported metadata format", func(t *testing.T) {
		runscBinPath := writeRunscBinary(t, runscBase)
		imagePath := writeImage(t, imageBase, "snap-uf", snapshotMetadata{
			SnapshotID:    "snap-uf",
			FormatVersion: 999,
			RunscVersion:  "release-x",
			RunscFlags:    map[string]string{"platform": "systrap"},
		})
		a := annos("snap-uf", imagePath, runscBinPath)
		if _, err := getRestoreConfigFromAnnotation(a); err == nil {
			t.Fatal("expected hard failure")
		}
	})
	t.Run("metadata missing platform", func(t *testing.T) {
		runscBinPath := writeRunscBinary(t, runscBase)
		imagePath := writeImage(t, imageBase, "snap-no-platform", snapshotMetadata{
			SnapshotID:    "snap-no-platform",
			FormatVersion: 1,
			RunscVersion:  "release-x",
			RunscFlags:    map[string]string{"file-access": "shared"},
		})
		a := annos("snap-no-platform", imagePath, runscBinPath)
		if _, err := getRestoreConfigFromAnnotation(a); err == nil {
			t.Fatal("expected hard failure on missing platform")
		}
	})
	t.Run("missing metadata file", func(t *testing.T) {
		runscBinPath := writeRunscBinary(t, runscBase)
		imagePath := filepath.Join(imageBase, "snap-nomd")
		if err := os.MkdirAll(imagePath, 0755); err != nil {
			t.Fatal(err)
		}
		a := annos("snap-nomd", imagePath, runscBinPath)
		if _, err := getRestoreConfigFromAnnotation(a); err == nil {
			t.Fatal("expected hard failure on missing metadata")
		}
	})
}
