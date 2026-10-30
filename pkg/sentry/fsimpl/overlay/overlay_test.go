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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// testOverlay is an overlay filesystem mounted over tmpfs layers.
type testOverlay struct {
	ctx    context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	// lowerRoot is the topmost lower layer, lowerRoots[0].
	lowerRoot  vfs.VirtualDentry
	lowerRoots []vfs.VirtualDentry
	upperRoot  vfs.VirtualDentry
	root       vfs.VirtualDentry
	mntns      *vfs.MountNamespace
	// cleanups tears down the mounts made so far, in reverse order of making.
	cleanups []func()
}

// cleanup tears down every mount the testOverlay made, most recent first.
func (o *testOverlay) cleanup() {
	for i := len(o.cleanups) - 1; i >= 0; i-- {
		o.cleanups[i]()
	}
}

// newLayer returns the root of a fresh, empty tmpfs, torn down at cleanup.
func (o *testOverlay) newLayer(t *testing.T) vfs.VirtualDentry {
	t.Helper()
	mntns, err := o.vfsObj.NewMountNamespace(o.ctx, o.creds, "", "tmpfs", &vfs.MountOptions{}, nil)
	if err != nil {
		o.cleanup()
		t.Fatalf("failed to create tmpfs layer: %v", err)
	}
	root := mntns.Root(o.ctx)
	o.cleanups = append(o.cleanups, func() {
		root.DecRef(o.ctx)
		mntns.DecRef(o.ctx)
	})
	return root
}

// mountOverlay mounts an overlay with the given upper layer, which may be the
// zero VirtualDentry for none, and lower layers, topmost first. On success it
// returns the overlay's root and mount namespace, torn down at cleanup.
func (o *testOverlay) mountOverlay(upper vfs.VirtualDentry, lowers []vfs.VirtualDentry) (vfs.VirtualDentry, *vfs.MountNamespace, error) {
	mntns, err := o.vfsObj.NewMountNamespace(o.ctx, o.creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOptions{
				UpperRoot:  upper,
				LowerRoots: lowers,
			},
		},
	}, nil)
	if err != nil {
		return vfs.VirtualDentry{}, nil, err
	}
	root := mntns.Root(o.ctx)
	o.cleanups = append(o.cleanups, func() {
		root.DecRef(o.ctx)
		mntns.DecRef(o.ctx)
	})
	return root, mntns, nil
}

// mntnsContext supplies the overlay's mount namespace, which RenameAt asks the
// context for. A reference is taken on each retrieval, as
// vfs.MountNamespaceFromContext promises, since the caller releases it.
type mntnsContext struct {
	context.Context
	mntns *vfs.MountNamespace
}

func (c *mntnsContext) Value(key any) any {
	if key == vfs.CtxMountNamespace {
		c.mntns.IncRef()
		return c.mntns
	}
	return c.Context.Value(key)
}

// newTestOverlay returns an overlay with an empty tmpfs upper layer and a
// single tmpfs lower layer. The caller must call cleanup when done.
func newTestOverlay(t *testing.T) *testOverlay {
	t.Helper()
	return newTestOverlayN(t, 1)
}

// newTestOverlayN returns an overlay with an empty tmpfs upper layer and
// numLower tmpfs lower layers, topmost first. The caller must call cleanup when
// done.
func newTestOverlayN(t *testing.T, numLower int) *testOverlay {
	t.Helper()
	ctx := contexttest.Context(t)
	// Root credentials, rather than the context's anonymous ones: renaming a
	// merged directory makes it opaque with a trusted.* xattr on the upper
	// layer, which needs CAP_SYS_ADMIN.
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType("tmpfs", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})

	o := &testOverlay{
		ctx:    ctx,
		creds:  creds,
		vfsObj: vfsObj,
	}
	o.lowerRoots = make([]vfs.VirtualDentry, numLower)
	for i := range o.lowerRoots {
		o.lowerRoots[i] = o.newLayer(t)
	}
	o.lowerRoot = o.lowerRoots[0]
	o.upperRoot = o.newLayer(t)

	root, mntns, err := o.mountOverlay(o.upperRoot, o.lowerRoots)
	if err != nil {
		o.cleanup()
		t.Fatalf("failed to create overlay mount: %v", err)
	}
	o.root = root
	o.mntns = mntns
	return o
}

// createFileOn creates a regular file named name under the given layer root.
func (o *testOverlay) createFileOn(t *testing.T, layerRoot vfs.VirtualDentry, name string) {
	t.Helper()
	fd, err := o.vfsObj.OpenAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  layerRoot,
		Start: layerRoot,
		Path:  fspath.Parse(name),
	}, &vfs.OpenOptions{
		Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("failed to create %q in the layer: %v", name, err)
	}
	fd.DecRef(o.ctx)
}

// layerIno returns the inode number that name has on the given layer root.
func (o *testOverlay) layerIno(t *testing.T, layerRoot vfs.VirtualDentry, name string) uint64 {
	t.Helper()
	stat, err := o.vfsObj.StatAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  layerRoot,
		Start: layerRoot,
		Path:  fspath.Parse(name),
	}, &vfs.StatOptions{})
	if err != nil {
		t.Fatalf("failed to stat %q on the layer: %v", name, err)
	}
	return stat.Ino
}

// createDirOn creates a directory named name under the given layer root.
func (o *testOverlay) createDirOn(t *testing.T, layerRoot vfs.VirtualDentry, name string) {
	t.Helper()
	if err := o.vfsObj.MkdirAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  layerRoot,
		Start: layerRoot,
		Path:  fspath.Parse(name),
	}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("failed to create directory %q in the layer: %v", name, err)
	}
}

// lookupOn returns the dentry for name under root, on which the caller holds a
// reference.
func (o *testOverlay) lookupOn(t *testing.T, root vfs.VirtualDentry, name string) vfs.VirtualDentry {
	t.Helper()
	vd, err := o.vfsObj.GetDentryAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(name),
	}, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("failed to look up %q: %v", name, err)
	}
	return vd
}

// createLowerFile creates a regular file named name in the topmost lower layer.
func (o *testOverlay) createLowerFile(t *testing.T, name string) {
	t.Helper()
	o.createFileOn(t, o.lowerRoot, name)
}

// getDentry returns the overlay dentry for name, on which the caller holds a
// reference.
func (o *testOverlay) getDentry(t *testing.T, name string) vfs.VirtualDentry {
	t.Helper()
	return o.lookupOn(t, o.root, name)
}

// copyUp copies name up to the upper layer by opening it for writing.
func (o *testOverlay) copyUp(t *testing.T, name string) {
	t.Helper()
	fd, err := o.vfsObj.OpenAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse(name),
	}, &vfs.OpenOptions{
		Flags: linux.O_WRONLY,
	})
	if err != nil {
		t.Fatalf("failed to open %q for writing: %v", name, err)
	}
	fd.DecRef(o.ctx)
}

// createLowerDir creates a directory named name in the lower layer.
func (o *testOverlay) createLowerDir(t *testing.T, name string) {
	t.Helper()
	if err := o.vfsObj.MkdirAt(o.ctx, o.creds, &vfs.PathOperation{
		Root:  o.lowerRoot,
		Start: o.lowerRoot,
		Path:  fspath.Parse(name),
	}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("failed to create directory %q in the lower layer: %v", name, err)
	}
}

// rename renames oldName to newName on the overlay.
func (o *testOverlay) rename(t *testing.T, oldName, newName string) {
	t.Helper()
	ctx := &mntnsContext{Context: o.ctx, mntns: o.mntns}
	if err := o.vfsObj.RenameAt(ctx, o.creds, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse(oldName),
	}, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse(newName),
	}, &vfs.RenameOptions{}); err != nil {
		t.Fatalf("failed to rename %q to %q: %v", oldName, newName, err)
	}
}

// unlink unlinks name on the overlay.
func (o *testOverlay) unlink(t *testing.T, name string) {
	t.Helper()
	ctx := &mntnsContext{Context: o.ctx, mntns: o.mntns}
	if err := o.vfsObj.UnlinkAt(ctx, o.creds, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse(name),
	}); err != nil {
		t.Fatalf("failed to unlink %q: %v", name, err)
	}
}

// rmdir removes the directory name on the overlay.
func (o *testOverlay) rmdir(t *testing.T, name string) {
	t.Helper()
	ctx := &mntnsContext{Context: o.ctx, mntns: o.mntns}
	if err := o.vfsObj.RmdirAt(ctx, o.creds, &vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse(name),
	}); err != nil {
		t.Fatalf("failed to rmdir %q: %v", name, err)
	}
}

// create creates a regular file or directory named name on the overlay, which
// puts it in the upper layer. Creating over a whiteout removes the whiteout,
// which asks the context for the mount namespace as a deletion does.
func (o *testOverlay) create(t *testing.T, name string, dir bool) {
	t.Helper()
	ctx := &mntnsContext{Context: o.ctx, mntns: o.mntns}
	pop := vfs.PathOperation{
		Root:  o.root,
		Start: o.root,
		Path:  fspath.Parse(name),
	}
	if dir {
		if err := o.vfsObj.MkdirAt(ctx, o.creds, &pop, &vfs.MkdirOptions{Mode: 0755}); err != nil {
			t.Fatalf("failed to create directory %q on the overlay: %v", name, err)
		}
		return
	}
	fd, err := o.vfsObj.OpenAt(ctx, o.creds, &pop, &vfs.OpenOptions{
		Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("failed to create %q on the overlay: %v", name, err)
	}
	fd.DecRef(o.ctx)
}

// fs returns the overlay filesystem.
func (o *testOverlay) fs() *filesystem {
	return o.root.Mount().Filesystem().Impl().(*filesystem)
}

// link creates a hard link newName to oldName on the overlay.
func (o *testOverlay) link(t *testing.T, oldName, newName string) {
	t.Helper()
	o.linkOn(t, o.root, oldName, newName)
}

// linkOn creates a hard link newName to oldName beneath root.
func (o *testOverlay) linkOn(t *testing.T, root vfs.VirtualDentry, oldName, newName string) {
	t.Helper()
	ctx := auth.ContextWithCredentials(o.ctx, o.creds)
	if err := o.vfsObj.LinkAt(ctx, o.creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(oldName),
	}, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(newName),
	}); err != nil {
		t.Fatalf("failed to link %q to %q: %v", newName, oldName, err)
	}
}
