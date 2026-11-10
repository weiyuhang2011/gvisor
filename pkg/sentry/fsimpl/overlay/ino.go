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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// Overlay inode numbers are laid out so that the files of a container image
// keep their layer inode numbers, as on Linux overlayfs over one filesystem,
// and files created in the container get numbers below 2^32:
//
//	[0, upperInoBase)                files on fs.rawDev, unchanged
//	[upperInoBase, allocInoBase)     upperInoBase + upper layer inode number
//	[allocInoBase, 2^32)             allocated by allocInoLocked()
//	[2^32, otherInoBase)             files on fs.rawDev, unchanged
//	otherInoBase | fsid<<inoFsidShift | ino   files on other layer devices,
//	                                 and upper layer files past upperInoLimit
//
// The overlay's own numbers take the top of the 32-bit space: ext4 inode
// numbers stay below the inode count, and XFS, whose allocation group n of up
// to 1 TiB starts at inode number n<<31, maps only the last blocks of a group
// there.
const (
	upperInoBase  = 1<<32 - 1<<28
	upperInoLimit = 1<<28 - 1<<24
	allocInoBase  = upperInoBase + upperInoLimit
	allocInoCount = 1<<32 - allocInoBase
	otherInoBase  = 1 << 52

	// inoFsidShift is the position of the fsid of other layer devices. Fsid
	// allocFsid continues allocInoLocked() once allocInoCount numbers are
	// used, and fsid upperFsid continues the upper layer's numbers, which only
	// grow since tmpfs never reuses them. Layer devices have fsids from
	// upperFsid+1.
	inoFsidShift = 40
	allocFsid    = 0
	upperFsid    = 1

	// maxFsid keeps inode numbers below 2^53, so that programs that store them
	// in floating-point numbers, e.g. JavaScript, still tell them apart.
	maxFsid = 1<<(52-inoFsidShift) - 1
)

// inoState is the inode numbering state of a filesystem. Its numbers that
// derive from layer inode numbers are not cached: see layerIno().
//
// +stateify savable
type inoState struct {
	// fsids maps the layer devices other than rawDev and upperDev to the
	// fsids that layerIno() puts in the inode numbers of their files.
	// lastFsid is the last fsid assigned. fsids and lastFsid are protected by
	// filesystem.devMu.
	fsids    map[layerDevNumber]uint64
	lastFsid uint64

	// rawDev is the device of the topmost lower layer's root, which holds the
	// files of a container image. Its files report their layer inode numbers
	// unchanged. rawDev is immutable.
	rawDev layerDevNumber

	// upperDev is the upper layer's device number, if there is an upper
	// layer. upperDev is immutable.
	upperDev layerDevNumber

	// heldIno counts, by inode number, the restored files that use a number
	// derived from a layer inode number. The layer may have been unpacked
	// again since checkpoint, so that another file now has that layer inode
	// number; layerIno() allocates that file a different number. heldIno is
	// protected by filesystem.dirInoCacheMu.
	heldIno map[uint64]int `state:"nosave"`

	// restoredLinks holds the restored dentries of lower layer files with
	// other links, whose other names must report the same inode numbers.
	// Once linksResolved is set, linkIno maps the current layer files of these
	// dentries to their numbers; see resolveRestoredLinks(). restoredLinks and
	// linkIno are protected by filesystem.dirInoCacheMu.
	restoredLinks map[*dentry]struct{}        `state:"nosave"`
	linkIno       map[layerDevNoAndIno]uint64 `state:"nosave"`
	linksMu       sync.Mutex                  `state:"nosave"`
	linksResolved atomicbitops.Bool           `state:"nosave"`

	// holdMappings is set once fs is restored. heldIno then also counts the
	// number that dirInoCache maps each upper layer file to, until the file is
	// gone; see releaseUpperIno(). holdMappings is protected by
	// filesystem.dirInoCacheMu.
	holdMappings bool `state:"nosave"`
}

// dentryInoState is the inode numbering state of a dentry.
type dentryInoState struct {
	// direntsStale is set when a child changed its inode number on copy-up,
	// so that dentry.dirents is rebuilt.
	direntsStale atomicbitops.Uint32

	// keepsIno is set on dentries that keep an inode number that a new
	// lookup of their file may not report: dentries loaded from a checkpoint,
	// which keep the number they had then, and after restore, deleted dentries
	// whose upper layer file was mapped to their number; see
	// releaseUpperIno(). Unless the dentry is a special file, fs.heldIno
	// counts its inode number until it is destroyed. keepsIno is only cleared
	// by copy-up, which excludes destruction.
	keepsIno atomicbitops.Bool

	// layerFileChecked caches isLayerFile() for a dentry that keeps its
	// number: layerFileSame or layerFileOther once known. The layer file of a
	// dentry does not change.
	layerFileChecked atomicbitops.Uint32

	// upperMapped is set if fs.dirInoCache may map the dentry's upper layer
	// file to its inode number; see releaseUpperIno(). upperMapped is
	// protected by dentry.copyMu.
	upperMapped bool
}

// initInoState initializes fs.inoState. rootStat is the stat of the root of
// the topmost layer.
func (fs *filesystem) initInoState(ctx context.Context, rootStat *linux.Statx) error {
	fs.fsids = make(map[layerDevNumber]uint64)
	fs.lastFsid = upperFsid
	fs.rawDev = layerDevNumber{rootStat.DevMajor, rootStat.DevMinor}
	if !fs.opts.UpperRoot.Ok() {
		return nil
	}
	fs.upperDev = fs.rawDev
	lowerRootStat, err := fs.vfsfs.VirtualFilesystem().StatAt(ctx, fs.creds, &vfs.PathOperation{
		Root:  fs.opts.LowerRoots[0],
		Start: fs.opts.LowerRoots[0],
	}, &vfs.StatOptions{})
	if err != nil {
		return err
	}
	fs.rawDev = layerDevNumber{lowerRootStat.DevMajor, lowerRootStat.DevMinor}
	return nil
}

// inoEncoding is how layerIno() derives the inode numbers of the files of one
// layer device: layer inode number i becomes base + i if i < limit, or
// overflowBase + i if limit <= i < overflowLimit, unless i is in
// [holeStart, holeEnd).
type inoEncoding struct {
	base          uint64
	limit         uint64
	overflowBase  uint64
	overflowLimit uint64
	holeStart     uint64
	holeEnd       uint64
}

// encode returns the inode number derived from layer inode number ino, or
// false if there is none.
func (e inoEncoding) encode(ino uint64) (uint64, bool) {
	switch {
	case ino >= e.holeStart && ino < e.holeEnd:
		return 0, false
	case ino < e.limit:
		return e.base + ino, true
	case ino < e.overflowLimit:
		return e.overflowBase + ino, true
	}
	return 0, false
}

// layerInoEncoding returns the inoEncoding of layer device dev.
func (fs *filesystem) layerInoEncoding(dev layerDevNumber) inoEncoding {
	switch {
	case dev == fs.rawDev:
		return inoEncoding{limit: otherInoBase, holeStart: upperInoBase, holeEnd: 1 << 32}
	case fs.opts.UpperRoot.Ok() && dev == fs.upperDev:
		return inoEncoding{
			base:          upperInoBase,
			limit:         upperInoLimit,
			overflowBase:  otherInoBase | upperFsid<<inoFsidShift,
			overflowLimit: 1 << inoFsidShift,
		}
	}
	if fsid, ok := fs.getFsid(dev); ok {
		return inoEncoding{base: otherInoBase | fsid<<inoFsidShift, limit: 1 << inoFsidShift}
	}
	return inoEncoding{}
}

// layerIno returns the inode number of layer file key, which is not a special
// file. Like Linux overlayfs with xino (fs/overlayfs/inode.c:
// ovl_map_dev_ino()), files on different layer devices, which share the
// overlay's device number, get disjoint inode numbers.
func (fs *filesystem) layerIno(ctx context.Context, key layerDevNoAndIno) uint64 {
	return fs.layerInoWithEncoding(ctx, key, fs.layerInoEncoding(key.layerDevNumber))
}

// layerInoWithEncoding is layerIno with enc = fs.layerInoEncoding(key's
// device) given.
func (fs *filesystem) layerInoWithEncoding(ctx context.Context, key layerDevNoAndIno, enc inoEncoding) uint64 {
	fs.resolveRestoredLinks(ctx)
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	return fs.layerInoLocked(key, enc)
}

// lookupIno is layerIno for the dentry d of layer file key. If d has an upper
// layer file, key is that file.
func (fs *filesystem) lookupIno(ctx context.Context, d *dentry, key layerDevNoAndIno) uint64 {
	enc := fs.layerInoEncoding(key.layerDevNumber)
	fs.resolveRestoredLinks(ctx)
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	ino := fs.layerInoLocked(key, enc)
	if _, ok := fs.dirInoCache[key]; ok && d.upperVD.Ok() {
		d.upperMapped = true
	}
	return ino
}

// Preconditions: fs.dirInoCacheMu must be locked.
func (fs *filesystem) layerInoLocked(key layerDevNoAndIno, enc inoEncoding) uint64 {
	if ino, ok := fs.dirInoCache[key]; ok {
		return ino
	}
	if ino, ok := fs.linkIno[key]; ok {
		return ino
	}
	if ino, ok := enc.encode(key.ino); ok && fs.heldIno[ino] == 0 {
		return ino
	}
	return fs.allocInoLocked(key)
}

// resolveRestoredLinks fills fs.linkIno once after restore. The layers may have
// been unpacked again since checkpoint, giving the files of restoredLinks new
// layer inode numbers, which only a stat of their layer files reveals.
func (fs *filesystem) resolveRestoredLinks(ctx context.Context) {
	if fs.linksResolved.Load() {
		return
	}
	fs.linksMu.Lock()
	defer fs.linksMu.Unlock()
	if fs.linksResolved.Load() {
		return
	}
	type link struct {
		d   *dentry
		vd  vfs.VirtualDentry
		key layerDevNoAndIno
		ok  bool
	}
	fs.dirInoCacheMu.Lock()
	links := make([]link, 0, len(fs.restoredLinks))
	for d := range fs.restoredLinks {
		// d's layer files stay referenced while d is in restoredLinks.
		vd := d.lowerVDs[0]
		vd.IncRef()
		links = append(links, link{d: d, vd: vd})
	}
	fs.dirInoCacheMu.Unlock()
	vfsObj := fs.vfsfs.VirtualFilesystem()
	for i := range links {
		l := &links[i]
		stat, err := vfsObj.StatAt(ctx, fs.creds, &vfs.PathOperation{
			Root:  l.vd,
			Start: l.vd,
		}, &vfs.StatOptions{Mask: linux.STATX_INO})
		l.vd.DecRef(ctx)
		l.key = layerDevNoAndIno{layerDevNumber{stat.DevMajor, stat.DevMinor}, stat.Ino}
		l.ok = err == nil && stat.Mask&linux.STATX_INO != 0
	}
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	for _, l := range links {
		if _, ok := fs.restoredLinks[l.d]; !ok || !l.ok {
			continue
		}
		if _, ok := fs.linkIno[l.key]; ok {
			continue
		}
		if fs.linkIno == nil {
			fs.linkIno = make(map[layerDevNoAndIno]uint64)
		}
		ino := l.d.ino.Load()
		fs.linkIno[l.key] = ino
		// The other names keep using ino once l.d is gone.
		fs.holdInoLocked(ino)
	}
	fs.restoredLinks = nil
	fs.linksResolved.Store(true)
}

// allocInoLocked allocates the inode number of layer file orig.
//
// Preconditions: fs.dirInoCacheMu must be locked.
func (fs *filesystem) allocInoLocked(orig layerDevNoAndIno) uint64 {
	n := fs.lastDirIno
	fs.lastDirIno++
	ino := allocInoBase + n
	if n >= allocInoCount {
		ino = otherInoBase | allocFsid<<inoFsidShift | (n - allocInoCount)
	}
	fs.dirInoCache[orig] = ino
	return ino
}

// newMergedDirIno returns the inode number of a directory whose bottommost
// layer file is orig and whose upper layer file is upper. A copied-up
// directory maps upper to its number, which then takes precedence: orig may
// be another file after restore. The mapping is added if missing, so that the
// directory keeps its number once a rename leaves it only on the upper layer.
func (fs *filesystem) newMergedDirIno(d *dentry, orig, upper layerDevNoAndIno) uint64 {
	enc := fs.layerInoEncoding(orig.layerDevNumber)
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	d.upperMapped = true
	if ino, ok := fs.dirInoCache[upper]; ok {
		return ino
	}
	ino := fs.layerInoLocked(orig, enc)
	fs.mapUpperLocked(upper, ino)
	return ino
}

// mapUpperLocked maps the upper layer file upper to inode number ino.
//
// Preconditions: fs.dirInoCacheMu must be locked.
func (fs *filesystem) mapUpperLocked(upper layerDevNoAndIno, ino uint64) {
	if _, ok := fs.dirInoCache[upper]; !ok && fs.holdMappings {
		fs.holdInoLocked(ino)
	}
	fs.dirInoCache[upper] = ino
}

// releaseUpperIno is called when d, whose upper layer file may be mapped to
// its inode number, was just removed or replaced. After restore, d holds its
// number while its FDs may use it. The mapping is removed once no other link
// of the upper layer file remains.
//
// Preconditions: d must not be copied up concurrently.
func (fs *filesystem) releaseUpperIno(ctx context.Context, d *dentry) {
	if !d.upperMapped {
		return
	}
	fs.dirInoCacheMu.Lock()
	if fs.holdMappings && !d.keepsIno.Load() {
		fs.holdInoLocked(d.ino.Load())
		d.keepsIno.Store(true)
	}
	fs.dirInoCacheMu.Unlock()
	stat, err := fs.vfsfs.VirtualFilesystem().StatAt(ctx, fs.creds, &vfs.PathOperation{
		Root:  d.upperVD,
		Start: d.upperVD,
	}, &vfs.StatOptions{Mask: linux.STATX_INO | linux.STATX_NLINK})
	if err != nil || stat.Mask&linux.STATX_INO == 0 {
		return
	}
	if !d.isDir() && (stat.Mask&linux.STATX_NLINK == 0 || stat.Nlink != 0) {
		return
	}
	key := layerDevNoAndIno{layerDevNumber{stat.DevMajor, stat.DevMinor}, stat.Ino}
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	ino, ok := fs.dirInoCache[key]
	if !ok {
		return
	}
	delete(fs.dirInoCache, key)
	if fs.holdMappings {
		fs.releaseInoLocked(ino)
	}
}

// mayBeLayerIno returns true if layerIno() may derive ino from a layer inode
// number, which another file may have after restore.
func mayBeLayerIno(ino uint64) bool {
	if ino < otherInoBase {
		return ino < upperInoBase || ino >= 1<<32
	}
	return ino >= otherInoBase|(upperFsid+1)<<inoFsidShift
}

// holdInoLocked records that a restored file uses inode number ino.
//
// Preconditions: fs.dirInoCacheMu must be locked.
func (fs *filesystem) holdInoLocked(ino uint64) {
	if !mayBeLayerIno(ino) {
		return
	}
	if fs.heldIno == nil {
		fs.heldIno = make(map[uint64]int)
	}
	fs.heldIno[ino]++
}

// releaseInoLocked undoes a call to holdInoLocked(ino).
//
// Preconditions: fs.dirInoCacheMu must be locked.
func (fs *filesystem) releaseInoLocked(ino uint64) {
	if n := fs.heldIno[ino]; n > 1 {
		fs.heldIno[ino] = n - 1
	} else {
		delete(fs.heldIno, ino)
	}
}

// getFsid returns the fsid of the layer device dev, or false if fsids are
// exhausted.
func (fs *filesystem) getFsid(dev layerDevNumber) (uint64, bool) {
	fs.devMu.Lock()
	defer fs.devMu.Unlock()
	if fsid, ok := fs.fsids[dev]; ok {
		return fsid, true
	}
	if fs.lastFsid == maxFsid {
		return 0, false
	}
	fs.lastFsid++
	fs.fsids[dev] = fs.lastFsid
	return fs.lastFsid, true
}

// keepCopiedUpIno maps upperKey, the upper layer file that d was copied up
// to, to d's inode number.
func (fs *filesystem) keepCopiedUpIno(d *dentry, upperKey layerDevNoAndIno) {
	ino := d.ino.Load()
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	fs.mapUpperLocked(upperKey, ino)
	d.upperMapped = true
}

// keepCopiedUpDirIno maps the upper layer file of d, a directory that was
// copied up, to d's inode number. d keeps its number while merged with the
// lower layer; once renamed, d is opaque and found only on the upper layer.
func (fs *filesystem) keepCopiedUpDirIno(ctx context.Context, d *dentry) error {
	upperStat, err := fs.vfsfs.VirtualFilesystem().StatAt(ctx, fs.creds, &vfs.PathOperation{
		Root:  d.upperVD,
		Start: d.upperVD,
	}, &vfs.StatOptions{
		Mask: linux.STATX_INO,
	})
	if err != nil {
		return err
	}
	if upperStat.Mask&linux.STATX_INO == 0 {
		return linuxerr.EREMOTE
	}
	fs.keepCopiedUpIno(d, layerDevNoAndIno{
		layerDevNumber: layerDevNumber{upperStat.DevMajor, upperStat.DevMinor},
		ino:            upperStat.Ino,
	})
	return nil
}

// setCopiedUpIno updates the device and inode numbers of d, a non-directory
// file that was copied up to the upper layer file with stat upperStat.
func (fs *filesystem) setCopiedUpIno(ctx context.Context, d *dentry, upperStat *linux.Statx) {
	upperKey := layerDevNoAndIno{
		layerDevNumber: layerDevNumber{upperStat.DevMajor, upperStat.DevMinor},
		ino:            upperStat.Ino,
	}
	switch {
	case d.isSpecialFile():
		d.devMajor.Store(upperStat.DevMajor)
		d.devMinor.Store(upperStat.DevMinor)
		d.ino.Store(upperStat.Ino)
	case d.nlink.Load() == 1:
		// As in Linux's ovl_getattr(), keep the lower inode number unless
		// copy-up broke lower hard links apart, which must not share one.
		fs.keepCopiedUpIno(d, upperKey)
		return
	default:
		oldIno := d.ino.Load()
		d.ino.Store(fs.lookupIno(ctx, d, upperKey))
		if d.keepsIno.Load() {
			fs.dirInoCacheMu.Lock()
			fs.releaseInoLocked(oldIno)
			delete(fs.restoredLinks, d)
			fs.dirInoCacheMu.Unlock()
			// d no longer keeps its former number.
			d.keepsIno.Store(false)
		}
	}
	if parent := d.parent.Load(); parent != nil {
		parent.direntsStale.Store(1)
	}
}

// Values of dentryInoState.layerFileChecked.
const (
	layerFileUnknown = iota
	layerFileSame
	layerFileOther
)

// direntInoBatch is the number of dirents numbered with one lock of
// filesystem.dirInoCacheMu.
const direntInoBatch = 128

// setDirentInosLocked sets the inode numbers of dirents to those that stat
// reports; see fs.lookupLocked(). dirents are those of d read from its layers,
// where layers[j] is the device of the j-th layer read, and its dirents start
// at index starts[j]. merged holds the indices of directories that also exist
// on a lower layer.
//
// Preconditions: Same as d.getDirentsLocked().
func (d *dentry) setDirentInosLocked(ctx context.Context, dirents []vfs.Dirent, layers []layerDevNumber, starts []int, merged map[int]struct{}, ds **[]*dentry) {
	// The upper layer, if read, is read first. Should d be copied up after its
	// layers were read, a lower layer on the upper layer's device may be taken
	// for it, which only makes children use the numbers that their dirents
	// derive anyway.
	upperRead := len(layers) != 0 && d.isCopiedUp() && d.fs.opts.UpperRoot.Ok() && layers[0] == d.fs.upperDev
	encs := make([]inoEncoding, len(layers))
	// pending holds the dirents numbered from their layer file alone, which
	// are numbered in batches below.
	pending := make([]bool, len(dirents))
	for j, dev := range layers {
		end := len(dirents)
		if j+1 < len(starts) {
			end = starts[j+1]
		}
		encs[j] = d.fs.layerInoEncoding(dev)
		for i := starts[j]; i < end; i++ {
			dirent := &dirents[i]
			key := layerDevNoAndIno{dev, dirent.Ino}
			_, isMerged := merged[i]
			// A merged directory's number comes from its bottommost layer, a
			// child that is not copied up yet but is on the upper layer is
			// being copied up, which settles its number or removes the upper
			// layer file, and a restored dentry keeps the number it had at
			// checkpoint. Other dentries have the number derived from the
			// dirent's layer file, unless their lookup crossed a mount on the
			// layer, e.g. a Kubernetes volume, in which case, as in Linux, the
			// dirent reports the file that the mount covers. So does a restored
			// dentry whose layer file is not the dirent's.
			if child := d.children[dirent.Name]; child != nil && (isMerged || j == 0 && upperRead && !child.isCopiedUp() || child.keepsIno.Load() && d.fs.isLayerFile(ctx, child, key)) {
				dirent.Ino = child.ino.Load()
				continue
			}
			switch dirent.Type {
			case linux.DT_FIFO, linux.DT_SOCK, linux.DT_CHR, linux.DT_BLK:
				continue
			case linux.DT_DIR:
				if isMerged {
					// Its number comes from its bottommost layer, which only
					// lookup determines, as in Linux's ovl_cache_update().
					if child, _, err := d.fs.getChildLocked(ctx, d, dirent.Name, ds); err == nil {
						dirent.Ino = child.ino.Load()
						continue
					}
					// Otherwise stat fails the same way, so no st_ino can
					// disagree.
				}
			}
			pending[i] = true
		}
	}

	d.fs.resolveRestoredLinks(ctx)
	for j, dev := range layers {
		end := len(dirents)
		if j+1 < len(starts) {
			end = starts[j+1]
		}
		for i := starts[j]; i < end; {
			d.fs.dirInoCacheMu.Lock()
			for n := 0; i < end && n < direntInoBatch; i++ {
				if pending[i] {
					dirents[i].Ino = d.fs.layerInoLocked(layerDevNoAndIno{dev, dirents[i].Ino}, encs[j])
					n++
				}
			}
			d.fs.dirInoCacheMu.Unlock()
		}
	}
}

// isLayerFile returns true if key, the layer file that a dirent of child
// names, is the layer file of child, a dentry that keeps its number and is not
// a merged directory.
func (fs *filesystem) isLayerFile(ctx context.Context, child *dentry, key layerDevNoAndIno) bool {
	switch child.layerFileChecked.Load() {
	case layerFileSame:
		return true
	case layerFileOther:
		return false
	}
	got, ok := fs.topLayerKey(ctx, child)
	if !ok {
		return false
	}
	if key != got {
		child.layerFileChecked.Store(layerFileOther)
		return false
	}
	child.layerFileChecked.Store(layerFileSame)
	return true
}

// topLayerKey returns the layer file of d's top layer, or false if its layer
// does not report an inode number.
func (fs *filesystem) topLayerKey(ctx context.Context, d *dentry) (layerDevNoAndIno, bool) {
	vd := d.topLayer()
	stat, err := fs.vfsfs.VirtualFilesystem().StatAt(ctx, fs.creds, &vfs.PathOperation{
		Root:  vd,
		Start: vd,
	}, &vfs.StatOptions{Mask: linux.STATX_INO})
	if err != nil || stat.Mask&linux.STATX_INO == 0 {
		return layerDevNoAndIno{}, false
	}
	return layerDevNoAndIno{layerDevNumber{stat.DevMajor, stat.DevMinor}, stat.Ino}, true
}

// refreshDirentInosLocked updates the inode numbers in fd.dirents to those that
// d reports now, keeping the entries and their order so that fd.off stays
// valid.
//
// Preconditions: fd.mu must be locked.
func (fd *directoryFD) refreshDirentInosLocked(ctx context.Context, d *dentry) error {
	current, err := d.getDirents(ctx)
	if err != nil {
		return err
	}
	inos := make(map[string]uint64, len(current))
	for _, dirent := range current {
		inos[dirent.Name] = dirent.Ino
	}
	dirents := make([]vfs.Dirent, len(fd.dirents))
	for i, dirent := range fd.dirents {
		if ino, ok := inos[dirent.Name]; ok {
			dirent.Ino = ino
		}
		dirents[i] = dirent
	}
	fd.dirents = dirents
	return nil
}

// holdRestoredInos is called after fs is loaded from a checkpoint. Lower
// layers may have been unpacked again, e.g. on another host, so their layer
// inode numbers may now belong to other files. Files keep reporting numbers
// derived from their current layer inode numbers, so these are unchanged
// unless the layers changed, except that the numbers of restored dentries and
// copied-up files, which keep them, are held (see d.markRestored()), so no
// two files share one.
func (fs *filesystem) holdRestoredInos() {
	fs.dirInoCacheMu.Lock()
	defer fs.dirInoCacheMu.Unlock()
	fs.holdMappings = true
	for key, ino := range fs.dirInoCache {
		if fs.opts.UpperRoot.Ok() && key.layerDevNumber == fs.upperDev {
			fs.holdInoLocked(ino)
			continue
		}
		delete(fs.dirInoCache, key)
	}
}

// markRestored records that d was loaded from a checkpoint.
func (d *dentry) markRestored() {
	d.keepsIno.Store(true)
	if d.isDir() && (!d.fs.opts.UpperRoot.Ok() || d.dirInoHash.layerDevNumber != d.fs.upperDev) {
		// The entry of d's former layer file was dropped on restore, and
		// another layer file may have that key now.
		d.dirInoHash = layerDevNoAndIno{}
	}
	if d.isSpecialFile() {
		return
	}
	d.upperMapped = d.isCopiedUp()
	d.fs.dirInoCacheMu.Lock()
	defer d.fs.dirInoCacheMu.Unlock()
	d.fs.holdInoLocked(d.ino.Load())
	if !d.isDir() && !d.isCopiedUp() && d.nlink.Load() > 1 {
		if d.fs.restoredLinks == nil {
			d.fs.restoredLinks = make(map[*dentry]struct{})
		}
		d.fs.restoredLinks[d] = struct{}{}
	}
}

// releaseKeptIno releases the inode number that d keeps; see keepsIno. It must
// be called before d's layer files are released; see resolveRestoredLinks().
func (d *dentry) releaseKeptIno() {
	if !d.keepsIno.Load() || d.isSpecialFile() {
		return
	}
	d.fs.dirInoCacheMu.Lock()
	defer d.fs.dirInoCacheMu.Unlock()
	d.fs.releaseInoLocked(d.ino.Load())
	delete(d.fs.restoredLinks, d)
}
