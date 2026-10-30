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

package overlay

import (
	"fmt"
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

type devIno struct {
	dev uint32
	ino uint64
}

// stat returns the device and inode numbers of name on the overlay.
func (o *testOverlay) stat(t *testing.T, name string) devIno {
	t.Helper()
	stat, err := o.vfsObj.StatAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse(name),
	}, &vfs.StatOptions{})
	if err != nil {
		t.Fatalf("failed to stat %q: %v", name, err)
	}
	return devIno{linux.MakeDeviceID(uint16(stat.DevMajor), stat.DevMinor), stat.Ino}
}

// readdir returns the d_ino of each entry of the overlay directory name.
func (o *testOverlay) readdir(t *testing.T, name string) map[string]uint64 {
	t.Helper()
	fd, err := o.vfsObj.OpenAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse(name),
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		t.Fatalf("failed to open directory %q: %v", name, err)
	}
	defer fd.DecRef(o.ctx)
	inos := make(map[string]uint64)
	if err := fd.IterDirents(o.ctx, vfs.IterDirentsCallbackFunc(func(dirent vfs.Dirent) error {
		inos[dirent.Name] = dirent.Ino
		return nil
	})); err != nil {
		t.Fatalf("failed to read directory %q: %v", name, err)
	}
	return inos
}

// checkDirents verifies that d_ino matches st_ino for every entry of the
// overlay root other than "..", whose st_ino is outside the overlay.
func (o *testOverlay) checkDirents(t *testing.T) {
	t.Helper()
	for name, ino := range o.readdir(t, "/") {
		if name == ".." {
			continue
		}
		if got := o.stat(t, name).ino; got != ino {
			t.Errorf("%q: d_ino %d, st_ino %d", name, ino, got)
		}
	}
}

func TestInoUniqueAcrossLayers(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	// Fresh tmpfs layers number their files alike, so layer inode numbers
	// collide unless the overlay keeps them apart.
	o.createFileOn(t, o.lowerRoot, "lower")
	o.createFileOn(t, o.upperRoot, "upper")
	o.createDirOn(t, o.lowerRoot, "lowerdir")
	o.createDirOn(t, o.upperRoot, "upperdir")

	root := o.stat(t, "/")
	seen := make(map[devIno]string)
	for _, name := range []string{"/", "lower", "upper", "lowerdir", "upperdir"} {
		s := o.stat(t, name)
		if s.dev != root.dev {
			t.Errorf("%q: st_dev %#x, root's %#x", name, s.dev, root.dev)
		}
		if prev, ok := seen[s]; ok {
			t.Errorf("%q and %q share (dev, ino) %v", name, prev, s)
		}
		seen[s] = name
		if s.ino >= 1<<32 {
			t.Errorf("%q: st_ino %#x does not fit in 32 bits", name, s.ino)
		}
	}
	// Files and directories of the image keep their layer inode numbers.
	for _, name := range []string{"lower", "lowerdir"} {
		if got, want := o.stat(t, name).ino, o.layerIno(t, o.lowerRoot, name); got != want {
			t.Errorf("%q: st_ino %#x, lower layer inode number %#x", name, got, want)
		}
	}
}

func TestInoDirentsMatchStat(t *testing.T) {
	o := newTestOverlayN(t, 2)
	defer o.cleanup()
	top, bottom := o.lowerRoots[0], o.lowerRoots[1]
	o.createFileOn(t, top, "file")
	o.linkOn(t, top, "file", "link")
	o.createDirOn(t, top, "dir")
	o.createFileOn(t, o.upperRoot, "upper")
	// merged is on all three layers, so its number comes from bottom.
	for _, layer := range []vfs.VirtualDentry{o.upperRoot, top, bottom} {
		o.createDirOn(t, layer, "merged")
	}
	o.createDirOn(t, bottom, "opaque")
	o.createFileOn(t, top, "copied")

	o.rmdir(t, "opaque")
	o.create(t, "opaque", true /* dir */)
	o.copyUp(t, "copied")

	// Read the directory before looking anything else up, so that d_ino of
	// most entries is computed from the layers rather than from dentries.
	dirents := o.readdir(t, "/")
	for name, ino := range dirents {
		if name == "." || name == ".." {
			continue
		}
		if got := o.stat(t, name).ino; got != ino {
			t.Errorf("%q: d_ino %d, st_ino %d", name, ino, got)
		}
	}
	if dirents["file"] != dirents["link"] {
		t.Errorf("hard links have d_ino %d and %d", dirents["file"], dirents["link"])
	}
	if got, want := dirents["."], o.stat(t, "/").ino; got != want {
		t.Errorf(".: d_ino %d, st_ino %d", got, want)
	}
}

func TestInoStableAcrossCopyUp(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "file")
	o.createLowerDir(t, "dir")
	o.createFileOn(t, o.lowerRoot, "dir/child")

	before := map[string]devIno{"file": o.stat(t, "file"), "dir": o.stat(t, "dir")}
	o.copyUp(t, "file")
	o.copyUp(t, "dir/child")
	for name, want := range before {
		if got := o.stat(t, name); got != want {
			t.Errorf("%q: (dev, ino) %v after copy-up, %v before", name, got, want)
		}
	}
	o.checkDirents(t)
}

func TestInoHardLinksSplitOnCopyUp(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "a")
	o.linkOn(t, o.lowerRoot, "a", "b")
	if a, b := o.stat(t, "a"), o.stat(t, "b"); a != b {
		t.Fatalf("lower hard links have (dev, ino) %v and %v", a, b)
	}
	o.readdir(t, "/")
	// Copy-up breaks the hard link, after which a and b are different files.
	o.copyUp(t, "a")
	if a, b := o.stat(t, "a"), o.stat(t, "b"); a == b {
		t.Errorf("a and b share (dev, ino) %v after copy-up", a)
	}
	o.checkDirents(t)
}

// lowerKey returns the layer file that name is on the topmost lower layer.
func (o *testOverlay) lowerKey(t *testing.T, name string) layerDevNoAndIno {
	t.Helper()
	stat, err := o.vfsObj.StatAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.lowerRoot,
		Start: o.lowerRoot,
		Path:  fspath.Parse(name),
	}, &vfs.StatOptions{})
	if err != nil {
		t.Fatalf("failed to stat %q on the lower layer: %v", name, err)
	}
	return layerDevNoAndIno{layerDevNumber{stat.DevMajor, stat.DevMinor}, stat.Ino}
}

// replaceOn replaces name under the given layer root with a new file or empty
// directory, which has a new layer inode number, as unpacking the layer again
// does.
func (o *testOverlay) replaceOn(t *testing.T, layerRoot vfs.VirtualDentry, name string, dir bool) {
	t.Helper()
	ctx := &mntnsContext{Context: o.ctx, mntns: o.mntns}
	pop := &vfs.PathOperation{Root: layerRoot, Start: layerRoot, Path: fspath.Parse(name)}
	if dir {
		if err := o.vfsObj.RmdirAt(ctx, o.creds, pop); err != nil {
			t.Fatalf("failed to remove directory %q from the layer: %v", name, err)
		}
		o.createDirOn(t, layerRoot, name)
		return
	}
	if err := o.vfsObj.UnlinkAt(ctx, o.creds, pop); err != nil {
		t.Fatalf("failed to unlink %q from the layer: %v", name, err)
	}
	o.createFileOn(t, layerRoot, name)
}

// restore does what loading the overlay from a checkpoint does to its inode
// numbers: dropping the unsaved fields, filesystem.afterLoad(), and
// dentry.afterLoad() for each dentry in the tree and for extra, which are not
// in the tree.
func (o *testOverlay) restore(extra ...*dentry) {
	fs := o.fs()
	fs.heldIno = nil
	fs.restoredLinks = nil
	fs.linkIno = nil
	fs.linksResolved.Store(false)
	fs.afterLoad(o.ctx)
	for _, d := range extra {
		d.markRestored()
	}
	var mark func(d *dentry)
	mark = func(d *dentry) {
		d.markRestored()
		d.dirMu.Lock()
		d.dirents = nil
		children := make([]*dentry, 0, len(d.children))
		for _, child := range d.children {
			if child != nil {
				children = append(children, child)
			}
		}
		d.dirMu.Unlock()
		for _, child := range children {
			mark(child)
		}
	}
	mark(o.root.Dentry().Impl().(*dentry))
}

func TestInoStableAcrossRestore(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "kept")
	o.createLowerFile(t, "later")
	o.createLowerDir(t, "dir")
	o.createFileOn(t, o.upperRoot, "upper")
	vd := o.getDentry(t, "kept")
	defer vd.DecRef(o.ctx)
	before := make(map[string]devIno)
	for _, name := range []string{"kept", "later", "dir", "upper"} {
		before[name] = o.stat(t, name)
	}

	// The layers are unchanged, so every file keeps its number, whether or
	// not it was in use at checkpoint.
	o.restore()
	for name, want := range before {
		if got := o.stat(t, name); got != want {
			t.Errorf("%q: (dev, ino) %v after restore, %v before", name, got, want)
		}
	}
	o.checkDirents(t)
	// Had the layer been unpacked again, another file could have kept's
	// former layer inode number; it must not report kept's number.
	if got := o.fs().layerIno(o.ctx, o.lowerKey(t, "kept")); got == before["kept"].ino {
		t.Errorf("a lower file with kept's layer inode number reports kept's inode number %#x", got)
	}
}

func TestInoRestoreAfterCopyUpWithoutLowerDentries(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "a")
	o.copyUp(t, "a")
	a := o.stat(t, "a")

	// No dentry for a lower file survives, yet a new lower file that takes
	// a's former layer inode number must not report a's number.
	o.restore()
	if got := o.stat(t, "a"); got != a {
		t.Errorf("a: (dev, ino) %v after restore, %v before", got, a)
	}
	if got := o.fs().layerIno(o.ctx, o.lowerKey(t, "a")); got == a.ino {
		t.Errorf("a lower file with a's former layer inode number reports a's inode number %#x", got)
	}
}

func TestInoRepeatedRestoreKeepsDeletedOpenFileNumber(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "deleted")
	fd, err := o.vfsObj.OpenAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse("deleted"),
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("failed to open deleted: %v", err)
	}
	defer fd.DecRef(o.ctx)
	o.unlink(t, "deleted")
	stat, err := fd.Stat(o.ctx, vfs.StatOptions{})
	if err != nil {
		t.Fatalf("fstat deleted: %v", err)
	}

	// The deleted file is no longer in the dentry tree, but its number is
	// still in use, so no other file may report it across restores.
	key := o.lowerKey(t, "deleted")
	d := fd.Dentry().Impl().(*dentry)
	for i := 0; i < 3; i++ {
		o.restore(d)
		if got := o.fs().layerIno(o.ctx, key); got == stat.Ino {
			t.Fatalf("restore %d: a lower file with the deleted file's layer inode number reports its inode number %#x", i+1, got)
		}
		if got, err := fd.Stat(o.ctx, vfs.StatOptions{}); err != nil || got.Ino != stat.Ino {
			t.Fatalf("restore %d: fstat deleted: inode number %#x, err %v; %#x before", i+1, got.Ino, err, stat.Ino)
		}
	}
}

func TestInoOtherLayerDevices(t *testing.T) {
	o := newTestOverlayN(t, 3)
	defer o.cleanup()
	middle, bottom := o.lowerRoots[1], o.lowerRoots[2]
	o.createFileOn(t, middle, "m")
	o.createFileOn(t, bottom, "a")
	o.createFileOn(t, bottom, "b")

	m := o.stat(t, "m")
	if got, want := m.ino, otherInoBase|uint64(upperFsid+1)<<inoFsidShift|o.layerIno(t, middle, "m"); got != want {
		t.Errorf("m: st_ino %#x, want %#x", got, want)
	}
	// Once fsids run out, files of another layer device get allocated
	// numbers.
	o.fs().lastFsid = maxFsid
	a, b := o.stat(t, "a"), o.stat(t, "b")
	for _, s := range []devIno{a, b} {
		if s.ino < allocInoBase || s.ino >= 1<<32 {
			t.Errorf("inode number %#x is not allocated after fsids ran out", s.ino)
		}
	}
	if a == b {
		t.Errorf("a and b share (dev, ino) %v", a)
	}
	if got := o.stat(t, "a"); got != a {
		t.Errorf("a: (dev, ino) %v on second stat, %v on first", got, a)
	}
	o.checkDirents(t)
}

func TestInoMappingsReleasedOnDelete(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	fs := o.fs()
	entries := func() int {
		fs.dirInoCacheMu.Lock()
		defer fs.dirInoCacheMu.Unlock()
		return len(fs.dirInoCache)
	}
	for _, name := range []string{"f", "h", "g"} {
		o.createLowerFile(t, name)
	}
	for _, name := range []string{"d", "e"} {
		o.createLowerDir(t, name)
	}
	base := entries()

	// A copied-up file maps its upper layer file until the file has no links.
	o.copyUp(t, "f")
	o.copyUp(t, "h")
	h := o.stat(t, "h")
	o.link(t, "h", "h2")
	if got := entries(); got != base+2 {
		t.Fatalf("%d dirInoCache entries after copying up f and h, want %d", got, base+2)
	}
	o.unlink(t, "f")
	o.unlink(t, "h")
	if got := entries(); got != base+1 {
		t.Errorf("%d dirInoCache entries after unlinking f and h, want %d", got, base+1)
	}
	if got := o.stat(t, "h2"); got != h {
		t.Errorf("h2: (dev, ino) %v, h had %v", got, h)
	}
	o.unlink(t, "h2")

	// So do copied-up directories, also once renamed onto the upper layer
	// only, and files that a rename replaces.
	for _, dir := range []string{"d", "e"} {
		o.create(t, dir+"/x", false)
		o.unlink(t, dir+"/x")
	}
	o.rename(t, "e", "e2")
	o.rmdir(t, "d")
	o.rmdir(t, "e2")
	o.copyUp(t, "g")
	o.create(t, "src", false)
	o.rename(t, "src", "g")
	o.unlink(t, "g")
	if got := entries(); got != base {
		t.Errorf("%d dirInoCache entries after deleting everything copied up, want %d", got, base)
	}

	// After restore, mappings hold their numbers until the upper file is gone.
	o.createLowerFile(t, "r")
	o.copyUp(t, "r")
	o.restore()
	o.createLowerFile(t, "s")
	o.copyUp(t, "s")
	r, s := o.stat(t, "r"), o.stat(t, "s")
	o.unlink(t, "r")
	o.unlink(t, "s")
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	for _, ino := range []uint64{r.ino, s.ino} {
		if n := fs.heldIno[ino]; n != 0 {
			t.Errorf("inode number %#x of a deleted copied-up file is still held %d times", ino, n)
		}
	}
	if got := len(fs.dirInoCache); got != base {
		t.Errorf("%d dirInoCache entries after deleting r and s, want %d", got, base)
	}
}

func TestInoDirentsOfMountPoints(t *testing.T) {
	o := newTestOverlayN(t, 2)
	defer o.cleanup()
	for _, name := range []string{"hosts", "resolv.conf", "source", "hostname", "hostname-source"} {
		o.createFileOn(t, o.lowerRoot, name)
	}
	o.createDirOn(t, o.lowerRoot, "volume")
	o.createDirOn(t, o.lowerRoot, "merged")
	o.createDirOn(t, o.lowerRoots[1], "merged")
	o.createFileOn(t, o.lowerRoots[1], "bottom")

	// A lookup that crosses a mount on the image layer, as of /etc/hosts or a
	// volume in Kubernetes, gives the dentry the number of the mount's file,
	// on another device or on the same one.
	other := otherInoBase | uint64(upperFsid+1)<<inoFsidShift | 1
	mounts := map[string]uint64{
		"hosts":       other,
		"volume":      other,
		"resolv.conf": o.fs().layerIno(o.ctx, o.lowerKey(t, "source")),
	}
	for name, ino := range mounts {
		vd := o.getDentry(t, name)
		defer vd.DecRef(o.ctx)
		vd.Dentry().Impl().(*dentry).ino.Store(ino)
	}
	// So does one whose layer file is the mount's file, which a restored
	// dentry is checked against.
	vd := o.getDentry(t, "hostname")
	defer vd.DecRef(o.ctx)
	d := vd.Dentry().Impl().(*dentry)
	d.lowerVDs[0].DecRef(o.ctx)
	d.lowerVDs[0] = o.lookupOn(t, o.lowerRoot, "hostname-source")
	d.ino.Store(o.fs().layerIno(o.ctx, o.lowerKey(t, "hostname-source")))
	// Merged directories and files of other layer devices are numbered on
	// those devices without crossing a mount.
	for _, name := range []string{"merged", "bottom"} {
		vd := o.getDentry(t, name)
		defer vd.DecRef(o.ctx)
	}

	check := func(covered ...string) {
		t.Helper()
		inos := o.readdir(t, "/")
		for _, name := range covered {
			if got, want := inos[name], o.layerIno(t, o.lowerRoot, name); got != want {
				t.Errorf("%q: d_ino %#x, want %#x of the file that the mount covers", name, got, want)
			}
		}
		for _, name := range []string{"merged", "bottom"} {
			s := o.stat(t, name)
			if s.ino < other-1 {
				t.Errorf("%q: st_ino %#x is not on another layer device", name, s.ino)
			}
			if got := inos[name]; got != s.ino {
				t.Errorf("%q: d_ino %#x, st_ino %#x", name, got, s.ino)
			}
		}
	}
	check("hosts", "volume", "resolv.conf", "hostname")
	// Across restore, a dentry keeps its number unless its layer file is not
	// the dirent's.
	o.restore()
	check("hostname")
	if got, want := o.readdir(t, "/")["resolv.conf"], o.stat(t, "resolv.conf").ino; got != want {
		t.Errorf("resolv.conf: d_ino %#x after restore, st_ino %#x", got, want)
	}
}

func TestInoLargeLayerNumbers(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	fs := o.fs()
	// Large XFS filesystems number files above 2^32. Files of the image keep
	// their numbers except in the range that the overlay numbers its own files
	// in, and beyond 52 bits.
	allocated := make(map[uint64]uint64)
	for _, tc := range []struct {
		ino       uint64
		unchanged bool
	}{
		{1 << 31, true},
		{upperInoBase - 1, true},
		{upperInoBase, false},
		{1<<32 - 1, false},
		{1 << 32, true},
		{1 << 38, true},
		{otherInoBase - 1, true},
		{otherInoBase, false},
	} {
		key := layerDevNoAndIno{fs.rawDev, tc.ino}
		got := fs.layerIno(o.ctx, key)
		switch {
		case tc.unchanged && got != tc.ino:
			t.Errorf("layer inode number %#x: inode number %#x, want it unchanged", tc.ino, got)
		case !tc.unchanged && (got < allocInoBase || got >= 1<<32):
			t.Errorf("layer inode number %#x: inode number %#x, want an allocated one", tc.ino, got)
		case !tc.unchanged:
			if prev, ok := allocated[got]; ok {
				t.Errorf("layer inode numbers %#x and %#x share inode number %#x", prev, tc.ino, got)
			}
			allocated[got] = tc.ino
		}
		if again := fs.layerIno(o.ctx, key); again != got {
			t.Errorf("layer inode number %#x: inode number %#x, then %#x", tc.ino, got, again)
		}
	}
	// Upper layer files past upperInoLimit, which a long-running container
	// reaches by creating files, are numbered without recording them.
	entries := len(fs.dirInoCache)
	for _, ino := range []uint64{upperInoLimit, 1<<inoFsidShift - 1} {
		want := otherInoBase | upperFsid<<inoFsidShift | ino
		if got := fs.layerIno(o.ctx, layerDevNoAndIno{fs.upperDev, ino}); got != want {
			t.Errorf("upper layer inode number %#x: inode number %#x, want %#x", ino, got, want)
		}
	}
	if got := len(fs.dirInoCache); got != entries {
		t.Errorf("numbering upper layer files past upperInoLimit added %d dirInoCache entries", got-entries)
	}
}

func TestInoDirentsNotKeptAfterFailedRebuild(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerDir(t, "dir")
	o.createFileOn(t, o.lowerRoot, "dir/a")
	o.linkOn(t, o.lowerRoot, "dir/a", "dir/b")
	o.createLowerFile(t, "file")
	// dir must be copied up before its dirents are cached. Otherwise the
	// direntsCopiedUp gate alone forces every reread, so the staleness check
	// and the failed-rebuild cache reset below would go untested.
	o.createDirOn(t, o.upperRoot, "dir")
	vd := o.getDentry(t, "dir")
	defer vd.DecRef(o.ctx)
	o.readdir(t, "dir")

	// Copy-up splits a from b, which makes the cached dirents of dir stale.
	// Then reading dir's lower layer fails, as a broken layer would.
	o.copyUp(t, "dir/a")
	d := vd.Dentry().Impl().(*dentry)
	saved := d.lowerVDs[0]
	d.lowerVDs[0] = o.lookupOn(t, o.lowerRoot, "file")
	defer func() {
		d.lowerVDs[0].DecRef(o.ctx)
		d.lowerVDs[0] = saved
	}()
	for i := 1; i <= 2; i++ {
		fd, err := o.vfsObj.OpenAt(o.ctx, o.creds, &vfs.PathOperation{
			Root:  o.root,
			Start: o.root,
			Path:  fspath.Parse("dir"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
		if err != nil {
			t.Fatalf("failed to open dir: %v", err)
		}
		err = fd.IterDirents(o.ctx, vfs.IterDirentsCallbackFunc(func(vfs.Dirent) error { return nil }))
		fd.DecRef(o.ctx)
		if err == nil {
			t.Fatalf("read %d of dir with a broken layer succeeded, from stale dirents", i)
		}
	}
}

func TestInoSameDeviceLayers(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	// An overlay mounted in the sandbox may have its upper and lower layers on
	// one filesystem, whose inode numbers are unique across both.
	o.createDirOn(t, o.lowerRoot, "upper")
	o.createDirOn(t, o.lowerRoot, "lower")
	o.createFileOn(t, o.lowerRoot, "lower/a")
	o.linkOn(t, o.lowerRoot, "lower/a", "lower/b")
	o.createFileOn(t, o.lowerRoot, "lower/c")
	upper, lower := o.lookupOn(t, o.lowerRoot, "upper"), o.lookupOn(t, o.lowerRoot, "lower")
	defer upper.DecRef(o.ctx)
	defer lower.DecRef(o.ctx)
	root, mntns, err := o.mountOverlay(upper, []vfs.VirtualDentry{lower})
	if err != nil {
		t.Fatalf("failed to mount the overlay: %v", err)
	}
	s := *o
	s.root, s.mntns, s.upperRoot, s.lowerRoot, s.lowerRoots = root, mntns, upper, lower, []vfs.VirtualDentry{lower}
	s.cleanups = nil
	s.create(t, "new", false /* dir */)

	for _, name := range []string{"a", "c"} {
		if got, want := s.stat(t, name).ino, s.layerIno(t, lower, name); got != want {
			t.Errorf("%q: st_ino %#x, layer inode number %#x", name, got, want)
		}
	}
	if got, want := s.stat(t, "new").ino, s.layerIno(t, upper, "new"); got != want {
		t.Errorf("new: st_ino %#x, layer inode number %#x", got, want)
	}

	// Across restore, copy-up keeps c's number and splits a from b.
	vd := s.getDentry(t, "a")
	before := map[string]devIno{"a": s.stat(t, "a"), "b": s.stat(t, "b"), "c": s.stat(t, "c")}
	s.restore()
	s.copyUp(t, "a")
	s.copyUp(t, "c")
	vd.DecRef(o.ctx)
	if got := s.stat(t, "a"); got == before["a"] {
		t.Errorf("a: (dev, ino) %v unchanged by copy-up of a hard link", got)
	}
	for _, name := range []string{"b", "c"} {
		if got := s.stat(t, name); got != before[name] {
			t.Errorf("%q: (dev, ino) %v, %v before restore", name, got, before[name])
		}
	}
	s.checkDirents(t)
}

func TestInoRenamedDirKeepsNumber(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerDir(t, "dir")
	o.createFileOn(t, o.lowerRoot, "dir/file")
	dir := o.stat(t, "dir")
	o.rename(t, "dir", "renamed")
	if got := o.stat(t, "renamed"); got != dir {
		t.Errorf("renamed: (dev, ino) %v, %v before rename", got, dir)
	}
	// The renamed directory is opaque, so a later lookup finds it only on the
	// upper layer.
	stat, err := o.vfsObj.StatAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.upperRoot,
		Start: o.upperRoot,
		Path:  fspath.Parse("renamed"),
	}, &vfs.StatOptions{})
	if err != nil {
		t.Fatalf("failed to stat renamed on the upper layer: %v", err)
	}
	upper := layerDevNoAndIno{layerDevNumber{stat.DevMajor, stat.DevMinor}, stat.Ino}
	if got := o.fs().layerIno(o.ctx, upper); got != dir.ino {
		t.Errorf("renamed found on the upper layer has inode number %#x, %#x before rename", got, dir.ino)
	}
}

func TestInoSpecialFileDirentsAfterCopyUp(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	// Keep the upper layer's inode numbers apart from the lower layer's.
	o.createFileOn(t, o.upperRoot, "pad1")
	o.createFileOn(t, o.upperRoot, "pad2")
	if err := o.vfsObj.MknodAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.lowerRoot,
		Start: o.lowerRoot,
		Path:  fspath.Parse("null"),
	}, &vfs.MknodOptions{Mode: linux.ModeCharacterDevice | 0666, DevMajor: 1, DevMinor: 3}); err != nil {
		t.Fatalf("failed to create null in the lower layer: %v", err)
	}
	before := o.readdir(t, "/")["null"]

	// Copy-up switches the device node to the upper layer's numbers, which
	// getdents must follow.
	if err := o.vfsObj.SetStatAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse("null"),
	}, &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0600}}); err != nil {
		t.Fatalf("failed to chmod null: %v", err)
	}
	if after := o.stat(t, "null").ino; after == before {
		t.Fatalf("null: st_ino %d unchanged by copy-up", after)
	}
	o.checkDirents(t)
}

func TestInoDirentsAfterRestoredDentryDropped(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "file")
	o.createLowerDir(t, "dir")
	file, dir := o.getDentry(t, "file"), o.getDentry(t, "dir")
	before := map[string]uint64{"file": o.stat(t, "file").ino, "dir": o.stat(t, "dir").ino}

	// The layer is unpacked again. getdents caches the numbers of the
	// restored dentries, which a new lookup no longer reports once the
	// dentries are gone.
	o.restore()
	o.replaceOn(t, o.lowerRoot, "file", false /* dir */)
	o.replaceOn(t, o.lowerRoot, "dir", true /* dir */)
	o.readdir(t, "/")
	file.DecRef(o.ctx)
	dir.DecRef(o.ctx)
	for name, ino := range before {
		if got := o.stat(t, name).ino; got == ino {
			t.Fatalf("%q: st_ino %#x unchanged by restore", name, got)
		}
	}
	o.checkDirents(t)
}

func TestInoCopiedUpDirKeepsNumberAcrossRestore(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerDir(t, "dir")
	o.createFileOn(t, o.lowerRoot, "dir/file")
	o.copyUp(t, "dir/file")
	dir := o.stat(t, "dir")

	// No dentry of dir survives restore. Merged, it is found through its
	// lower layer file; renamed, only through its upper layer file.
	o.restore()
	if got := o.stat(t, "dir"); got != dir {
		t.Errorf("dir: (dev, ino) %v after restore, %v before", got, dir)
	}
	o.rename(t, "dir", "renamed")
	if got := o.stat(t, "renamed"); got != dir {
		t.Errorf("renamed: (dev, ino) %v after rename, %v before restore", got, dir)
	}
	o.checkDirents(t)
}

func TestInoHardLinkCopyUpAfterRestore(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "a")
	o.linkOn(t, o.lowerRoot, "a", "b")
	vd := o.getDentry(t, "a")
	a := o.stat(t, "a")

	// Copy-up splits a from b, so a no longer uses the number it held across
	// restore, which b keeps reporting.
	o.restore()
	o.copyUp(t, "a")
	vd.DecRef(o.ctx)
	if got := o.stat(t, "a"); got == a {
		t.Errorf("a: (dev, ino) %v unchanged by copy-up of a hard link", got)
	}
	if got := o.stat(t, "b"); got != a {
		t.Errorf("b: (dev, ino) %v, %v before restore", got, a)
	}
	o.checkDirents(t)
}

func TestInoRestoredHardLinkKeepsNumber(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "a")
	o.linkOn(t, o.lowerRoot, "a", "b")
	vd := o.getDentry(t, "a")
	defer vd.DecRef(o.ctx)
	a := o.stat(t, "a")

	// a's number is held across restore, but b, first looked up after
	// restore, is the same file.
	o.restore()
	if got := o.stat(t, "b"); got != a {
		t.Errorf("b: (dev, ino) %v after restore, a's %v", got, a)
	}
	o.checkDirents(t)
}

func TestInoRestoredHardLinkAfterUnpack(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "a")
	o.linkOn(t, o.lowerRoot, "a", "b")
	vd := o.getDentry(t, "a")
	defer vd.DecRef(o.ctx)
	a := o.stat(t, "a")

	// The layer is unpacked again, so a and b are a new file with a new layer
	// inode number. The restored dentry of a reopens its layer file by path,
	// as the gofer does.
	o.replaceOn(t, o.lowerRoot, "a", false /* dir */)
	if err := o.vfsObj.UnlinkAt(&mntnsContext{Context: o.ctx, mntns: o.mntns}, o.creds, &vfs.PathOperation{
		Root:  o.lowerRoot,
		Start: o.lowerRoot,
		Path:  fspath.Parse("b"),
	}); err != nil {
		t.Fatalf("failed to unlink b from the layer: %v", err)
	}
	o.linkOn(t, o.lowerRoot, "a", "b")
	d := vd.Dentry().Impl().(*dentry)
	d.lowerVDs[0].DecRef(o.ctx)
	d.lowerVDs[0] = o.lookupOn(t, o.lowerRoot, "a")

	o.restore()
	if got := o.stat(t, "b"); got != a {
		t.Errorf("b: (dev, ino) %v after restore, a's %v", got, a)
	}
	o.checkDirents(t)
}

func TestInoDirFDAfterRestore(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "file")
	fd, err := o.vfsObj.OpenAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		t.Fatalf("failed to open the overlay root: %v", err)
	}
	defer fd.DecRef(o.ctx)
	read := func() map[string]uint64 {
		t.Helper()
		inos := make(map[string]uint64)
		if err := fd.IterDirents(o.ctx, vfs.IterDirentsCallbackFunc(func(dirent vfs.Dirent) error {
			inos[dirent.Name] = dirent.Ino
			return nil
		})); err != nil {
			t.Fatalf("failed to read the overlay root: %v", err)
		}
		return inos
	}
	before := read()

	// The FD keeps the entries it read before restore, across which the layer
	// is unpacked again. A seek back to a nonzero offset reuses them, while a
	// seek to offset 0 would read the entries again.
	o.restore()
	fd.Impl().(*directoryFD).afterLoad(o.ctx)
	o.replaceOn(t, o.lowerRoot, "file", false /* dir */)
	if _, err := fd.Seek(o.ctx, -1, linux.SEEK_CUR); err != nil {
		t.Fatalf("failed to seek back in the overlay root: %v", err)
	}
	after := read()
	if len(after) != 1 {
		t.Fatalf("got entries %v after seeking back by one entry, want only file", after)
	}
	if got, want := after["file"], o.stat(t, "file").ino; got != want {
		t.Errorf("file: d_ino %d from entries read before restore, st_ino %d", got, want)
	}
	if after["file"] == before["file"] {
		t.Errorf("file: d_ino %d unchanged by unpacking the layer again", after["file"])
	}
}

func TestInoDeletedOpenCopiedUpFileAfterRestore(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "a")
	key := o.lowerKey(t, "a")
	o.copyUp(t, "a")

	// a was copied up before checkpoint and had no dentry then. After
	// restore it is opened, unlinked while open, and the image is unpacked
	// again, so that another lower file may have a's former layer inode
	// number; it must not report the number that a's FD still reports.
	o.restore()
	fd, err := o.vfsObj.OpenAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse("a"),
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("failed to open a: %v", err)
	}
	defer fd.DecRef(o.ctx)
	o.unlink(t, "a")
	stat, err := fd.Stat(o.ctx, vfs.StatOptions{})
	if err != nil {
		t.Fatalf("fstat a: %v", err)
	}
	if got := o.fs().layerIno(o.ctx, key); got == stat.Ino {
		t.Errorf("a lower file with a's former layer inode number reports the inode number %#x of a's open FD", got)
	}
}

func TestInoRmdirAfterRestoreKeepsOtherMapping(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerDir(t, "d")
	key := o.lowerKey(t, "d")
	vd := o.getDentry(t, "d")
	defer vd.DecRef(o.ctx)

	// After restore, the image is unpacked again and another file has d's
	// former layer inode number. d still holds its number, so that file is
	// allocated another one, which removing d must not drop.
	o.restore()
	fs := o.fs()
	other := fs.layerIno(o.ctx, key)
	o.rmdir(t, "d")
	if got := fs.layerIno(o.ctx, key); got != other {
		t.Errorf("the file with d's former layer inode number has inode number %#x after rmdir, %#x before", got, other)
	}
}

func TestInoDeletedOpenHardLinksAfterRestore(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "a")
	key := o.lowerKey(t, "a")
	o.copyUp(t, "a")
	o.link(t, "a", "b")

	// After restore, a and b are opened, both names are unlinked, and b is
	// closed. a's FD still reports the number that a kept, so another lower
	// file with a's former layer inode number must not report it.
	o.restore()
	open := func(name string) *vfs.FileDescription {
		fd, err := o.vfsObj.OpenAt(o.ctx, o.creds, &vfs.PathOperation{
			Root:  o.root,
			Start: o.root,
			Path:  fspath.Parse(name),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("failed to open %q: %v", name, err)
		}
		return fd
	}
	fa := open("a")
	defer fa.DecRef(o.ctx)
	fb := open("b")
	o.unlink(t, "a")
	o.unlink(t, "b")
	fb.DecRef(o.ctx)
	stat, err := fa.Stat(o.ctx, vfs.StatOptions{})
	if err != nil {
		t.Fatalf("fstat a: %v", err)
	}
	if got := o.fs().layerIno(o.ctx, key); got == stat.Ino {
		t.Errorf("a lower file with a's former layer inode number reports the inode number %#x of a's open FD", got)
	}
}

func TestInoDirentsDuringCopyUp(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "a")
	vd := o.getDentry(t, "a")
	defer vd.DecRef(o.ctx)
	want := o.stat(t, "a").ino

	// Copy-up creates the upper file before it records the number that a
	// keeps, and getdents may run in between.
	o.createFileOn(t, o.upperRoot, "a")
	o.readdir(t, "/")
	upperVD := o.lookupOn(t, o.upperRoot, "a")
	upperStat, err := o.vfsObj.StatAt(o.ctx, o.creds, &vfs.PathOperation{Root: upperVD, Start: upperVD}, &vfs.StatOptions{})
	if err != nil {
		t.Fatalf("failed to stat the upper layer file: %v", err)
	}
	d := vd.Dentry().Impl().(*dentry)
	d.copyMu.Lock()
	d.upperVD = upperVD
	d.copiedUp.Store(1)
	o.fs().setCopiedUpIno(o.ctx, d, &upperStat)
	d.copyMu.Unlock()

	if got := o.stat(t, "a").ino; got != want {
		t.Fatalf("a: st_ino %#x after copy-up, %#x before", got, want)
	}
	if got := o.readdir(t, "/")["a"]; got != want {
		t.Errorf("a: d_ino %#x after copy-up, st_ino %#x", got, want)
	}
}

func TestInoDirentsDuringFailedCopyUp(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	o.createLowerFile(t, "a")
	vd := o.getDentry(t, "a")
	defer vd.DecRef(o.ctx)
	want := o.stat(t, "a").ino

	// Copy-up creates the upper file, getdents runs, and copy-up fails and
	// removes the upper file.
	o.createFileOn(t, o.upperRoot, "a")
	o.readdir(t, "/")
	if err := o.vfsObj.UnlinkAt(&mntnsContext{Context: o.ctx, mntns: o.mntns}, o.creds, &vfs.PathOperation{
		Root:  o.upperRoot,
		Start: o.upperRoot,
		Path:  fspath.Parse("a"),
	}); err != nil {
		t.Fatalf("failed to unlink a from the upper layer: %v", err)
	}
	if got := o.readdir(t, "/")["a"]; got != want {
		t.Errorf("a: d_ino %#x after failed copy-up, st_ino %#x", got, want)
	}
}

func TestInoConcurrentNumbering(t *testing.T) {
	o := newTestOverlay(t)
	defer o.cleanup()
	const files, dirs = 64, 8
	for i := 0; i < files; i++ {
		o.createLowerFile(t, fmt.Sprintf("f%d", i))
	}
	for i := 0; i < dirs; i++ {
		o.createLowerDir(t, fmt.Sprintf("d%d", i))
		o.createFileOn(t, o.lowerRoot, fmt.Sprintf("d%d/x", i))
	}
	at := func(name string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: o.root, Start: o.root, Path: fspath.Parse(name)}
	}
	open := func(name string, flags uint32) error {
		fd, err := o.vfsObj.OpenAt(o.ctx, o.creds, at(name), &vfs.OpenOptions{Flags: flags, Mode: 0644})
		if err != nil {
			return err
		}
		defer fd.DecRef(o.ctx)
		if flags&linux.O_DIRECTORY == 0 {
			return nil
		}
		return fd.IterDirents(o.ctx, vfs.IterDirentsCallbackFunc(func(vfs.Dirent) error { return nil }))
	}

	// Lookups, getdents, copy-up of files and directories, and creation and
	// removal of files run concurrently in the same directories.
	mntnsCtx := &mntnsContext{Context: o.ctx, mntns: o.mntns}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				f := fmt.Sprintf("f%d", (g*31+i)%files)
				d := fmt.Sprintf("d%d", (g+i)%dirs)
				var err error
				switch i % 5 {
				case 0:
					err = open("/", linux.O_RDONLY|linux.O_DIRECTORY)
				case 1:
					_, err = o.vfsObj.StatAt(o.ctx, o.creds, at(f), &vfs.StatOptions{})
				case 2:
					err = open(f, linux.O_WRONLY)
				case 3:
					err = open(d, linux.O_RDONLY|linux.O_DIRECTORY)
				case 4:
					n := fmt.Sprintf("%s/n%d-%d", d, g, i)
					if err = open(n, linux.O_WRONLY|linux.O_CREAT|linux.O_EXCL); err == nil {
						err = o.vfsObj.UnlinkAt(mntnsCtx, o.creds, at(n))
					}
				}
				if err != nil {
					t.Errorf("goroutine %d, step %d: %v", g, i, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	seen := make(map[devIno]string)
	for _, dir := range append([]string{"/"}, func() []string {
		var ds []string
		for i := 0; i < dirs; i++ {
			ds = append(ds, fmt.Sprintf("d%d", i))
		}
		return ds
	}()...) {
		for name, ino := range o.readdir(t, dir) {
			if name == "." || name == ".." {
				continue
			}
			path := name
			if dir != "/" {
				path = dir + "/" + name
			}
			s := o.stat(t, path)
			if s.ino != ino {
				t.Errorf("%q: d_ino %#x, st_ino %#x", path, ino, s.ino)
			}
			if prev, ok := seen[s]; ok {
				t.Errorf("%q and %q share (dev, ino) %v", path, prev, s)
			}
			seen[s] = path
		}
	}
}
