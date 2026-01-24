// Copyright 2025 The gVisor Authors.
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

package specutils

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/runsc/config"
)

// DiffResult represents a specific difference item.
type DiffResult struct {
	Field       string      // Field path, e.g. "Process.User.UID"
	OldValue    interface{} // Value from checkpoint
	NewValue    interface{} // Value from restore
	Description string      // Description of the difference
}

// formatValue formats a value to a readable string.
func formatValue(v interface{}) string {
	if v == nil {
		return "<nil>"
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	result := string(data)
	if len(result) > 1024 {
		return result[:1024] + "... (truncated)"
	}
	return result
}

// findFirstDiff recursively finds the first specific difference between two values.
func findFirstDiff(path string, oldVal, newVal reflect.Value) *DiffResult {
	// Handle invalid values
	if !oldVal.IsValid() && !newVal.IsValid() {
		return nil
	}
	if !oldVal.IsValid() {
		return &DiffResult{
			Field:       path,
			OldValue:    "<invalid>",
			NewValue:    newVal.Interface(),
			Description: "old value is invalid",
		}
	}
	if !newVal.IsValid() {
		return &DiffResult{
			Field:       path,
			OldValue:    oldVal.Interface(),
			NewValue:    "<invalid>",
			Description: "new value is invalid",
		}
	}

	// Type mismatch
	if oldVal.Type() != newVal.Type() {
		return &DiffResult{
			Field:       path,
			OldValue:    fmt.Sprintf("%v (type: %v)", oldVal.Interface(), oldVal.Type()),
			NewValue:    fmt.Sprintf("%v (type: %v)", newVal.Interface(), newVal.Type()),
			Description: "type mismatch",
		}
	}

	switch oldVal.Kind() {
	case reflect.Ptr:
		if oldVal.IsNil() && newVal.IsNil() {
			return nil
		}
		if oldVal.IsNil() {
			return &DiffResult{
				Field:       path,
				OldValue:    nil,
				NewValue:    newVal.Elem().Interface(),
				Description: "old is nil, new is not",
			}
		}
		if newVal.IsNil() {
			return &DiffResult{
				Field:       path,
				OldValue:    oldVal.Elem().Interface(),
				NewValue:    nil,
				Description: "old is not nil, new is nil",
			}
		}
		return findFirstDiff(path, oldVal.Elem(), newVal.Elem())

	case reflect.Struct:
		t := oldVal.Type()
		for i := 0; i < oldVal.NumField(); i++ {
			fieldName := t.Field(i).Name
			fieldPath := path + "." + fieldName
			if path == "" {
				fieldPath = fieldName
			}
			diff := findFirstDiff(fieldPath, oldVal.Field(i), newVal.Field(i))
			if diff != nil {
				return diff
			}
		}
		return nil

	case reflect.Slice, reflect.Array:
		if oldVal.Len() != newVal.Len() {
			return &DiffResult{
				Field:       path,
				OldValue:    fmt.Sprintf("length=%d", oldVal.Len()),
				NewValue:    fmt.Sprintf("length=%d", newVal.Len()),
				Description: "array/slice length mismatch",
			}
		}
		for i := 0; i < oldVal.Len(); i++ {
			elemPath := fmt.Sprintf("%s[%d]", path, i)
			diff := findFirstDiff(elemPath, oldVal.Index(i), newVal.Index(i))
			if diff != nil {
				return diff
			}
		}
		return nil

	case reflect.Map:
		if oldVal.Len() != newVal.Len() {
			return &DiffResult{
				Field:       path,
				OldValue:    fmt.Sprintf("length=%d", oldVal.Len()),
				NewValue:    fmt.Sprintf("length=%d", newVal.Len()),
				Description: "map length mismatch",
			}
		}
		for _, key := range oldVal.MapKeys() {
			keyStr := fmt.Sprintf("%v", key.Interface())
			elemPath := fmt.Sprintf("%s[%s]", path, keyStr)
			oldElem := oldVal.MapIndex(key)
			newElem := newVal.MapIndex(key)
			if !newElem.IsValid() {
				return &DiffResult{
					Field:       elemPath,
					OldValue:    oldElem.Interface(),
					NewValue:    "<missing>",
					Description: fmt.Sprintf("key %v missing in new map", key.Interface()),
				}
			}
			diff := findFirstDiff(elemPath, oldElem, newElem)
			if diff != nil {
				return diff
			}
		}
		// Check for keys in new map that are missing in old map
		for _, key := range newVal.MapKeys() {
			if !oldVal.MapIndex(key).IsValid() {
				keyStr := fmt.Sprintf("%v", key.Interface())
				elemPath := fmt.Sprintf("%s[%s]", path, keyStr)
				return &DiffResult{
					Field:       elemPath,
					OldValue:    "<missing>",
					NewValue:    newVal.MapIndex(key).Interface(),
					Description: fmt.Sprintf("key %v missing in old map", key.Interface()),
				}
			}
		}
		return nil

	case reflect.Interface:
		if oldVal.IsNil() && newVal.IsNil() {
			return nil
		}
		if oldVal.IsNil() || newVal.IsNil() {
			var oldI, newI interface{}
			if !oldVal.IsNil() {
				oldI = oldVal.Interface()
			}
			if !newVal.IsNil() {
				newI = newVal.Interface()
			}
			return &DiffResult{
				Field:       path,
				OldValue:    oldI,
				NewValue:    newI,
				Description: "nil mismatch",
			}
		}
		return findFirstDiff(path, oldVal.Elem(), newVal.Elem())

	default:
		// Compare basic types directly
		if !reflect.DeepEqual(oldVal.Interface(), newVal.Interface()) {
			return &DiffResult{
				Field:       path,
				OldValue:    oldVal.Interface(),
				NewValue:    newVal.Interface(),
				Description: "value mismatch",
			}
		}
		return nil
	}
}

// getFirstDiffMsg returns a formatted message describing the first difference between two values.
func getFirstDiffMsg(field string, oldV, newV any) string {
	oldVal := reflect.ValueOf(oldV)
	newVal := reflect.ValueOf(newV)

	diff := findFirstDiff(field, oldVal, newVal)
	if diff != nil {
		return fmt.Sprintf("field %s: %s, checkpoint=%s, restore=%s",
			diff.Field, diff.Description, formatValue(diff.OldValue), formatValue(diff.NewValue))
	}
	return ""
}

func validateErrorWithMsg(field, cName string, oldV, newV any, msg string) error {
	return fmt.Errorf("%q does not match across checkpoint restore for container: %q, checkpoint %#v restore %#v, got error %v", field, cName, oldV, newV, msg)
}

func validateError(field, cName string, oldV, newV any) error {
	return fmt.Errorf("%q does not match across checkpoint restore for container: %q, checkpoint %#v restore %#v", field, cName, oldV, newV)
}

func cloneMount(mnt specs.Mount) specs.Mount {
	cloneMnt := specs.Mount{
		Source:      mnt.Source,
		Destination: mnt.Destination,
		Type:        mnt.Type,
	}
	cloneMnt.Options = make([]string, len(mnt.Options))
	copy(cloneMnt.Options, mnt.Options)
	sort.Strings(cloneMnt.Options)
	cloneMnt.UIDMappings = make([]specs.LinuxIDMapping, len(mnt.UIDMappings))
	copy(cloneMnt.UIDMappings, mnt.UIDMappings)
	cloneMnt.GIDMappings = make([]specs.LinuxIDMapping, len(mnt.GIDMappings))
	copy(cloneMnt.GIDMappings, mnt.GIDMappings)
	return cloneMnt
}

// validateMounts validates the mounts in the checkpoint and restore spec.
// Duplicate mounts are allowed iff all the fields in the mount are same.
func validateMounts(field, cName string, o, n []specs.Mount) error {
	// Create a new mount map without source as source path can vary
	// across checkpoint restore.
	oldMnts := make(map[string]specs.Mount)
	for _, m := range o {
		oldMnts[m.Destination] = cloneMount(m)
	}
	newMnts := make(map[string]specs.Mount)
	for _, m := range n {
		mnt := cloneMount(m)
		oldMnt, ok := oldMnts[mnt.Destination]
		if !ok {
			return validateErrorWithMsg(field, cName, o, n,
				fmt.Sprintf("mount destination %q not found in checkpoint", mnt.Destination))
		}

		// Duplicate mounts are allowed iff all fields in specs.Mount are same.
		if val, ok := newMnts[mnt.Destination]; ok {
			if !reflect.DeepEqual(val, mnt) {
				diffMsg := getFirstDiffMsg(field+"["+mnt.Destination+"].duplicate", val, mnt)
				return validateErrorWithMsg(field, cName, o, n,
					fmt.Sprintf("invalid mount in the restore spec, %s", diffMsg))
			}
			continue
		}
		newMnts[mnt.Destination] = mnt

		if err := validateArray(field+"["+mnt.Destination+"].UIDMappings", cName, oldMnt.UIDMappings, mnt.UIDMappings); err != nil {
			return err
		}
		oldMnt.UIDMappings, mnt.UIDMappings = []specs.LinuxIDMapping{}, []specs.LinuxIDMapping{}
		if err := validateArray(field+"["+mnt.Destination+"].GIDMappings", cName, oldMnt.GIDMappings, mnt.GIDMappings); err != nil {
			return err
		}
		oldMnt.GIDMappings, mnt.GIDMappings = []specs.LinuxIDMapping{}, []specs.LinuxIDMapping{}

		oldMnt.Source, mnt.Source = "", ""
		if !reflect.DeepEqual(oldMnt, mnt) {
			diffMsg := getFirstDiffMsg(field+"["+mnt.Destination+"]", oldMnt, mnt)
			return validateErrorWithMsg(field, cName, o, n, diffMsg)
		}
	}
	if len(oldMnts) != len(newMnts) {
		// Collect mount destinations that only exist in checkpoint
		var missingInRestore []string
		for dest := range oldMnts {
			if _, ok := newMnts[dest]; !ok {
				missingInRestore = append(missingInRestore, dest)
			}
		}
		return validateErrorWithMsg(field, cName, o, n,
			fmt.Sprintf("mount count mismatch: checkpoint has %d, restore has %d, mounts only in checkpoint: %v",
				len(oldMnts), len(newMnts), missingInRestore))
	}
	return nil
}

func validateDevices(field, cName string, o, n []specs.LinuxDevice) error {
	var err error
	o, n, err = removeNvproxyFrontendDevices(field, cName, o, n)
	if err != nil {
		return err
	}
	if len(o) != len(n) {
		return validateErrorWithMsg(field, cName, o, n,
			fmt.Sprintf("device count mismatch: checkpoint has %d, restore has %d", len(o), len(n)))
	}
	if len(o) == 0 {
		return nil
	}

	// Create with only Path and Type fields as other fields can vary during restore.
	devs := make(map[specs.LinuxDevice]struct{})
	for _, d := range o {
		dev := specs.LinuxDevice{
			Path: d.Path,
			Type: d.Type,
		}
		if _, ok := devs[dev]; ok {
			return fmt.Errorf("duplicate device found in the spec %v before checkpoint for container %v", o, cName)
		}
		devs[dev] = struct{}{}
	}
	for _, d := range n {
		dev := specs.LinuxDevice{
			Path: d.Path,
			Type: d.Type,
		}
		if _, ok := devs[dev]; !ok {
			return validateErrorWithMsg(field, cName, o, n,
				fmt.Sprintf("device not found in checkpoint: path=%s, type=%s", d.Path, d.Type))
		}
		delete(devs, dev)
	}
	if len(devs) != 0 {
		// Collect devices that only exist in checkpoint
		var missingDevs []string
		for dev := range devs {
			missingDevs = append(missingDevs, fmt.Sprintf("%s(%s)", dev.Path, dev.Type))
		}
		return validateErrorWithMsg(field, cName, o, n,
			fmt.Sprintf("devices only in checkpoint: %v", missingDevs))
	}
	return nil
}

// These annotations are allowed to be changed during restore.
var allowedRestoreFlagAnnotations = []string{
	annotationFlagPrefix + "debug",
	annotationFlagPrefix + "debug-log",
	annotationFlagPrefix + "debug-command",
	annotationFlagPrefix + "debug-log-format",
	annotationFlagPrefix + "strace",
	annotationFlagPrefix + "strace-syscalls",
	annotationFlagPrefix + "strace-log-size",
	annotationFlagPrefix + "log-packets",
}

const annotationMountPrefix = "dev.gvisor.spec.mount."

func shouldValidateAnnotation(key string) bool {
	const (
		gvisorPrefix    = "dev.gvisor."
		internalPrefix  = "dev.gvisor.internal."
		cgroupParentKey = "dev.gvisor.spec.cgroup-parent"
	)
	// Only validate gVisor annotations.
	if !strings.HasPrefix(key, gvisorPrefix) {
		return false
	}
	// Do not validate internal annotations. They might container
	// checkpoint/restore specific information which ought to change.
	if strings.HasPrefix(key, internalPrefix) {
		return false
	}
	// Do not validate container name remap annotations. These are only set
	// during restore.
	if strings.HasPrefix(key, annotationContainerNameRemap) {
		return false
	}
	// The source of a mount can change during restore.
	if strings.HasPrefix(key, annotationMountPrefix) && strings.HasSuffix(key, ".source") {
		return false
	}
	// cgroup-parent contains Pod UID which changes on every Pod creation,
	// so it must be skipped during restore validation.
	if key == cgroupParentKey {
		return false
	}
	// Flag annotations controlling debug logging can change. They don't impact
	// the restorability of the snapshot.
	if strings.HasPrefix(key, annotationFlagPrefix) {
		for _, allowed := range allowedRestoreFlagAnnotations {
			if key == allowed {
				return false
			}
		}
	}
	return true
}

// isMountOptionsAnnotation reports whether key is a
// "dev.gvisor.spec.mount.<name>.options" annotation.
func isMountOptionsAnnotation(key string) bool {
	rest, ok := strings.CutPrefix(key, annotationMountPrefix)
	if !ok {
		return false
	}
	name, field, ok := strings.Cut(rest, ".")
	return ok && name != "" && field == "options"
}

// stripMountOptionsSize removes "size=<value>" tokens from a comma-separated
// mount options string. The container runtime shim may populate "size=" from
// the host tmpfs backing a pod volume (e.g. /dev/shm sized from node
// allocatable memory by kubelet), which can vary across checkpoint and restore
// hosts while the restored sandbox tmpfs retains its checkpointed size limit.
func stripMountOptionsSize(opts string) string {
	if opts == "" {
		return ""
	}
	var kept []string
	for _, opt := range strings.Split(opts, ",") {
		if opt == "" || strings.HasPrefix(opt, "size=") {
			continue
		}
		kept = append(kept, opt)
	}
	return strings.Join(kept, ",")
}

func extractAnnotationsToValidate(o map[string]string) map[string]string {
	n := make(map[string]string)
	for key, val := range o {
		if !shouldValidateAnnotation(key) {
			continue
		}
		if isMountOptionsAnnotation(key) {
			val = stripMountOptionsSize(val)
			if val == "" {
				continue
			}
		}
		n[key] = val
	}
	return n
}

func validateAnnotations(cName string, before, after map[string]string) error {
	oldM := extractAnnotationsToValidate(before)
	newM := extractAnnotationsToValidate(after)
	if !reflect.DeepEqual(oldM, newM) {
		// Find the specific annotation that differs
		for k, v := range oldM {
			if newV, ok := newM[k]; !ok {
				return validateErrorWithMsg("Annotations", cName, oldM, newM,
					fmt.Sprintf("annotation %q missing in restore, checkpoint value=%s", k, v))
			} else if v != newV {
				return validateErrorWithMsg("Annotations", cName, oldM, newM,
					fmt.Sprintf("annotation %q value different: checkpoint=%s, restore=%s", k, v, newV))
			}
		}
		for k, v := range newM {
			if _, ok := oldM[k]; !ok {
				return validateErrorWithMsg("Annotations", cName, oldM, newM,
					fmt.Sprintf("annotation %q missing in checkpoint, restore value=%s", k, v))
			}
		}
		return validateError("Annotations", cName, oldM, newM)
	}
	for key, oldVal := range before {
		if isMountOptionsAnnotation(key) && oldVal != after[key] {
			log.Warningf("Annotation %q changed during restore for container %q: checkpoint %q, restore %q; checkpointed tmpfs size limit is retained", key, cName, oldVal, after[key])
		}
	}
	for key, newVal := range after {
		if _, ok := before[key]; !ok && isMountOptionsAnnotation(key) && newVal != "" {
			log.Warningf("Annotation %q changed during restore for container %q: checkpoint %q, restore %q; checkpointed tmpfs size limit is retained", key, cName, "", newVal)
		}
	}
	return nil
}

// validateArray performs a deep comparison of two arrays, checking for equality
// at every level of nesting. Note that this method:
// * does not allow duplicates in the arrays.
// * does not depend on the order of the elements in the arrays.
func validateArray[T any](field, cName string, oldArr, newArr []T) error {
	if len(oldArr) != len(newArr) {
		return validateErrorWithMsg(field, cName, oldArr, newArr,
			fmt.Sprintf("array length mismatch: checkpoint has %d, restore has %d", len(oldArr), len(newArr)))
	}
	if len(oldArr) == 0 {
		return nil
	}
	oldMap := make(map[any]struct{})
	newMap := make(map[any]struct{})
	for i := 0; i < len(oldArr); i++ {
		key := oldArr[i]
		if _, ok := oldMap[key]; ok {
			return validateErrorWithMsg(field, cName, oldArr, newArr, "duplicate value in checkpoint array")
		}
		oldMap[key] = struct{}{}

		key = newArr[i]
		if _, ok := newMap[key]; ok {
			return validateErrorWithMsg(field, cName, oldArr, newArr, "duplicate value in restore array")
		}
		newMap[key] = struct{}{}
	}
	if !reflect.DeepEqual(oldMap, newMap) {
		// Find the specific element that differs
		for key := range oldMap {
			if _, ok := newMap[key]; !ok {
				return validateErrorWithMsg(field, cName, oldArr, newArr,
					fmt.Sprintf("element only in checkpoint: %s", formatValue(key)))
			}
		}
		for key := range newMap {
			if _, ok := oldMap[key]; !ok {
				return validateErrorWithMsg(field, cName, oldArr, newArr,
					fmt.Sprintf("element only in restore: %s", formatValue(key)))
			}
		}
		return validateError(field, cName, oldArr, newArr)
	}

	return nil
}

func validateMap[K comparable, V comparable](field, cName string, oldM map[K]V, newM map[K]V) error {
	if len(oldM) != len(newM) {
		return validateErrorWithMsg(field, cName, oldM, newM,
			fmt.Sprintf("map length mismatch: checkpoint has %d, restore has %d", len(oldM), len(newM)))
	}
	for k, v1 := range oldM {
		v2, ok := newM[k]
		if !ok {
			return validateErrorWithMsg(field, cName, oldM, newM,
				fmt.Sprintf("key %v missing in restore, checkpoint value=%s", k, formatValue(v1)))
		}
		if v1 != v2 {
			return validateErrorWithMsg(field, cName, oldM, newM,
				fmt.Sprintf("key %v value mismatch: checkpoint=%s, restore=%s", k, formatValue(v1), formatValue(v2)))
		}
	}
	return nil
}

func validateCapabilities(field, cName string, oldCaps, newCaps *specs.LinuxCapabilities) error {
	if oldCaps == nil && newCaps == nil {
		return nil
	}
	if oldCaps == nil || newCaps == nil {
		oldStr := formatValue(oldCaps)
		newStr := formatValue(newCaps)
		return validateErrorWithMsg(field, cName, oldCaps, newCaps,
			fmt.Sprintf("nil mismatch: checkpoint=%s, restore=%s", oldStr, newStr))
	}

	if err := validateArray(field+".Bounding", cName, oldCaps.Bounding, newCaps.Bounding); err != nil {
		return err
	}
	if err := validateArray(field+".Effective", cName, oldCaps.Effective, newCaps.Effective); err != nil {
		return err
	}
	if err := validateArray(field+".Inheritable", cName, oldCaps.Inheritable, newCaps.Inheritable); err != nil {
		return err
	}
	if err := validateArray(field+".Permitted", cName, oldCaps.Permitted, newCaps.Permitted); err != nil {
		return err
	}
	if err := validateArray(field+".Ambient", cName, oldCaps.Ambient, newCaps.Ambient); err != nil {
		return err
	}
	return nil
}

func validateResources(field, cName string, oldR, newR *specs.LinuxResources) error {
	if oldR == nil && newR == nil {
		return nil
	}
	if oldR == nil || newR == nil {
		oldStr := formatValue(oldR)
		newStr := formatValue(newR)
		return validateErrorWithMsg(field, cName, oldR, newR,
			fmt.Sprintf("nil mismatch: checkpoint=%s, restore=%s", oldStr, newStr))
	}
	before := *oldR
	after := *newR
	if err := validateArray(field+".HugepageLimits", cName, before.HugepageLimits, after.HugepageLimits); err != nil {
		return err
	}
	before.HugepageLimits, after.HugepageLimits = nil, nil

	// LinuxResources.Devices is not used in gVisor, also the major and minor
	// versions of the devices can change across checkpoint restore. Mark them
	// to nil as there is no need to validate each device.
	before.Devices, after.Devices = nil, nil

	if err := validateMap(field+".Rdma", cName, before.Rdma, after.Rdma); err != nil {
		return err
	}
	before.Rdma, after.Rdma = nil, nil
	if err := validateMap(field+".Unified", cName, before.Unified, after.Unified); err != nil {
		return err
	}
	before.Unified, after.Unified = nil, nil

	if !reflect.DeepEqual(before, after) {
		diffMsg := getFirstDiffMsg(field, before, after)
		return validateErrorWithMsg(field, cName, oldR, newR, diffMsg)
	}
	return nil
}

func copyNamespaceArr(namespaceArr []specs.LinuxNamespace) []specs.LinuxNamespace {
	arr := make([]specs.LinuxNamespace, 0, len(namespaceArr))
	for _, n := range namespaceArr {
		// Namespace path can change during restore.
		arr = append(arr, specs.LinuxNamespace{Type: n.Type})
	}
	return arr
}

func validateNamespaces(field, cName string, oldN, newN []specs.LinuxNamespace) error {
	oldArr := copyNamespaceArr(oldN)
	newArr := copyNamespaceArr(newN)
	return validateArray(field, cName, oldArr, newArr)
}

func validateStruct(field, cName string, oldS, newS any) error {
	if !reflect.DeepEqual(oldS, newS) {
		diffMsg := getFirstDiffMsg(field, oldS, newS)
		return validateErrorWithMsg(field, cName, oldS, newS, diffMsg)
	}
	return nil
}

func ifNil[T any](v *T) *T {
	if v != nil {
		return v
	}
	var t T
	return &t
}

// TODO(b/397790973): Check why the exec path gets resolved inconsistently. We
// are not resolving any paths in the spec, maybe this is happening at a higher
// layer. Ideally we should not be resolving any paths, this is a
// workaround fix.
func validateArgs(oldArgs, newArgs []string, cName string) error {
	if len(oldArgs) != len(newArgs) {
		return validateErrorWithMsg("Args", cName, oldArgs, newArgs,
			fmt.Sprintf("args count mismatch: checkpoint has %d (%v), restore has %d (%v)",
				len(oldArgs), oldArgs, len(newArgs), newArgs))
	}

	if len(oldArgs) == 0 {
		return nil
	}

	if oldArgs[0] != newArgs[0] {
		oldExecName := filepath.Base(oldArgs[0])
		newExecName := filepath.Base(newArgs[0])
		if oldExecName != newExecName {
			return validateErrorWithMsg("Args", cName, oldArgs, newArgs,
				fmt.Sprintf("exec name mismatch: checkpoint=%s, restore=%s", oldExecName, newExecName))
		}
		log.Warningf("Validating args with the exec paths, old: %v new: %v", oldArgs[0], newArgs[0])
	}

	if !slices.Equal(oldArgs[1:], newArgs[1:]) {
		return validateErrorWithMsg("Args", cName, oldArgs, newArgs,
			fmt.Sprintf("args mismatch: checkpoint=%v, restore=%v", oldArgs[1:], newArgs[1:]))
	}
	return nil
}

func validateSpecForContainer(oSpec, nSpec *specs.Spec, cName string) error {
	oldSpec := *oSpec
	newSpec := *nSpec

	// Validate OCI version.
	if oldSpec.Version != newSpec.Version {
		return validateErrorWithMsg("OCI Version", cName, oldSpec.Version, newSpec.Version,
			fmt.Sprintf("version mismatch: checkpoint=%s, restore=%s", oldSpec.Version, newSpec.Version))
	}
	oldSpec.Version, newSpec.Version = "", ""

	// Validate specs.Spec.Root. Note that Root.Path can change during restore.
	oldSpec.Root, newSpec.Root = ifNil(oldSpec.Root), ifNil(newSpec.Root)
	oldRoot, newRoot := *oldSpec.Root, *newSpec.Root
	if oldRoot.Readonly != newRoot.Readonly {
		return validateErrorWithMsg("Root.Readonly", cName, oldRoot.Readonly, newRoot.Readonly,
			fmt.Sprintf("readonly flag mismatch: checkpoint=%v, restore=%v", oldRoot.Readonly, newRoot.Readonly))
	}
	oldSpec.Root.Path, newSpec.Root.Path = "", ""

	// Validate specs.Spec.Mounts.
	if err := validateMounts("Mounts", cName, oldSpec.Mounts, newSpec.Mounts); err != nil {
		return err
	}
	oldSpec.Mounts, newSpec.Mounts = nil, nil

	// Validate specs.Annotations.
	if err := validateAnnotations(cName, oldSpec.Annotations, newSpec.Annotations); err != nil {
		return err
	}
	oldSpec.Annotations, newSpec.Annotations = nil, nil

	// Validate specs.Process.
	oldSpec.Process, newSpec.Process = ifNil(oldSpec.Process), ifNil(newSpec.Process)
	oldProcess, newProcess := *oldSpec.Process, *newSpec.Process
	if oldProcess.Terminal != newProcess.Terminal {
		return validateErrorWithMsg("Terminal", cName, oldProcess.Terminal, newProcess.Terminal,
			fmt.Sprintf("terminal flag mismatch: checkpoint=%v, restore=%v", oldProcess.Terminal, newProcess.Terminal))
	}
	if oldProcess.Cwd != newProcess.Cwd {
		return validateError("Cwd", cName, oldProcess.Cwd, newProcess.Cwd)
	}
	if err := validateStruct("User", cName, oldProcess.User, newProcess.User); err != nil {
		return err
	}
	oldProcess.User, newProcess.User = specs.User{}, specs.User{}
	if err := validateArray("Rlimits", cName, oldProcess.Rlimits, newProcess.Rlimits); err != nil {
		return err
	}
	oldProcess.Rlimits, newProcess.Rlimits = nil, nil
	if err := validateArgs(oldProcess.Args, newProcess.Args, cName); err != nil {
		return err
	}
	oldProcess.Args, newProcess.Args = nil, nil
	if err := validateCapabilities("Capabilities", cName, oldProcess.Capabilities, newProcess.Capabilities); err != nil {
		return err
	}
	oldProcess.Capabilities, newProcess.Capabilities = nil, nil

	// Validate specs.Linux.
	oldSpec.Linux, newSpec.Linux = ifNil(oldSpec.Linux), ifNil(newSpec.Linux)
	oldLinux, newLinux := *oldSpec.Linux, *newSpec.Linux
	if err := validateMap("Sysctl", cName, oldLinux.Sysctl, newLinux.Sysctl); err != nil {
		return err
	}
	oldLinux.Sysctl, newLinux.Sysctl = nil, nil
	if err := validateStruct("Seccomp", cName, oldLinux.Seccomp, newLinux.Seccomp); err != nil {
		return err
	}
	oldLinux.Seccomp, newLinux.Seccomp = nil, nil
	if err := validateDevices("Devices", cName, oldLinux.Devices, newLinux.Devices); err != nil {
		return err
	}
	oldLinux.Devices, newLinux.Devices = nil, nil
	if err := validateResources("Resources", cName, oldLinux.Resources, newLinux.Resources); err != nil {
		// Resource limits can be changed during restore, log a warning and do not
		// return error.
		log.Warningf("specs.Linux.Resources has been changed during restore, err %v", err)
	}
	oldLinux.Resources, newLinux.Resources = nil, nil
	if err := validateArray("UIDMappings", cName, oldLinux.UIDMappings, newLinux.UIDMappings); err != nil {
		return err
	}
	oldLinux.UIDMappings, newLinux.UIDMappings = nil, nil
	if err := validateArray("GIDMappings", cName, oldLinux.GIDMappings, newLinux.GIDMappings); err != nil {
		return err
	}
	oldLinux.GIDMappings, newLinux.GIDMappings = nil, nil
	if err := validateNamespaces("Namespace", cName, oldLinux.Namespaces, newLinux.Namespaces); err != nil {
		return err
	}
	oldLinux.Namespaces, newLinux.Namespaces = nil, nil

	// Hostname, Domainname, Environment variables, OOMScoreAdj and
	// CgroupsPath are allowed to change during restore. OOMScoreAdj only
	// affects host OOM-kill ordering of the sandbox and gofer processes, and
	// may be derived from the host (e.g. Kubernetes computes it from node
	// memory capacity for Burstable pods). Hooks contain callbacks for
	// lifecycle of the container such as prestart and teardown, and can
	// change. Do not validate these fields.
	oldSpec.Hostname, newSpec.Hostname = "", ""
	oldSpec.Domainname, newSpec.Domainname = "", ""
	oldProcess.Env, newProcess.Env = nil, nil
	oldProcess.OOMScoreAdj, newProcess.OOMScoreAdj = nil, nil
	oldLinux.CgroupsPath, newLinux.CgroupsPath = "", ""
	oldSpec.Hooks, newSpec.Hooks = nil, nil

	// Validate remaining fields of specs.Process.
	if ok := reflect.DeepEqual(oldProcess, newProcess); !ok {
		diffMsg := getFirstDiffMsg("Process", oldProcess, newProcess)
		return validateErrorWithMsg("Process", cName, oSpec, nSpec, diffMsg)
	}
	oldSpec.Process, newSpec.Process = nil, nil

	// Validate remaining fields of specs.Linux.
	if ok := reflect.DeepEqual(oldLinux, newLinux); !ok {
		diffMsg := getFirstDiffMsg("Linux", oldLinux, newLinux)
		return validateErrorWithMsg("Linux", cName, oSpec, nSpec, diffMsg)
	}
	oldSpec.Linux, newSpec.Linux = nil, nil

	if ok := reflect.DeepEqual(oldSpec, newSpec); !ok {
		diffMsg := getFirstDiffMsg("Spec", oldSpec, newSpec)
		return validateErrorWithMsg("Spec", cName, oSpec, nSpec, diffMsg)
	}
	return nil
}

// Validate OCI specs before restoring the containers.
func validateSpecs(oldSpecs, newSpecs map[string]*specs.Spec) error {
	for cName, newSpec := range newSpecs {
		oldSpec, ok := oldSpecs[cName]
		if !ok {
			return fmt.Errorf("checkpoint image does not contain spec for container: %q", cName)
		}
		if err := validateSpecForContainer(oldSpec, newSpec, cName); err != nil {
			return fmt.Errorf("failed to validate spec for container %q: %w", cName, err)
		}
	}

	return nil
}

// RestoreValidateSpec deals with spec validation according to the given policy during restore.
func RestoreValidateSpec(oldSpecs, newSpecs map[string]*specs.Spec, conf *config.Config) error {
	switch conf.RestoreSpecValidation {
	case config.RestoreSpecValidationIgnore:
		return nil
	case config.RestoreSpecValidationWarning:
		// Log a warning if the spec validation fails.
		if err := validateSpecs(oldSpecs, newSpecs); err != nil {
			log.Warningf("Failed to validate restore spec (ignoring error as per configuration): %v", err)
		}
	case config.RestoreSpecValidationEnforce:
		// Restoring containers will be aborted if spec validation fails.
		if err := validateSpecs(oldSpecs, newSpecs); err != nil {
			return fmt.Errorf("failed to validate restore spec: %w", err)
		}
	default:
		return fmt.Errorf("invalid option for restore spec validation %d", conf.RestoreSpecValidation)
	}
	return nil
}

// ConvertSpecsToString returns the map of container specs in string format.
func ConvertSpecsToString(specs map[string]*specs.Spec) (string, error) {
	jsonData, err := json.Marshal(specs)
	if err != nil {
		return "", fmt.Errorf("json marshal error to convert container specs map to string, %v", err)
	}
	return string(jsonData), nil
}

// GetSpecsFromString returns the map of container specs from string.
func GetSpecsFromString(checkpointedSpecs string) (map[string]*specs.Spec, error) {
	var containerSpecs map[string]*specs.Spec
	err := json.Unmarshal([]byte(checkpointedSpecs), &containerSpecs)
	if err != nil {
		return nil, fmt.Errorf("json unmarshal error to get container specs map, %v", err)
	}
	return containerSpecs, nil
}
