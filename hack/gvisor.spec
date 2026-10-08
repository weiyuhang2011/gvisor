%{?!version: %{error: You did not specify a version (%%version)}}

Summary:        gvisor %{version} release package
Name:           gvisor
Version:        %{version}
License:        Apache-2.0
Release:        1
BuildArch:      x86_64
Group:          Development/Tools
Source0:        gvisor.tar.gz

# TencentOS Server 3's rpm-build/debugedit cannot rewrite source paths in Go's
# DWARF 5. Skip the optional debugsource package; debuginfo retains all symbols.
%undefine _debugsource_packages

# TencentOS Server 3's dwz cannot deduplicate Go's DWARF 5. This affects only
# debuginfo size, not its symbol or source mappings.
%undefine _find_debuginfo_dwz_opts

# TencentOS Server 3's gdb-add-index cannot index Go's DWARF 5. GDB can scan
# DWARF directly, so omitting the optional index affects startup performance.
%undefine _include_gdb_index

# gvisor-sentry-prewarmer is a 4KiB freestanding C stub built with
# -Wl,--build-id=none so it fits in one page. RPM otherwise aborts when
# generating .build-id links for that ELF.
%global _missing_build_ids_terminate_build 0

%description
gVisor is a user-space kernel, written in Go, that implements a substantial
portion of the Linux system surface. It includes an Open Container Initiative
(OCI) runtime called runsc that provides an isolation boundary between the
application and the host kernel.

%prep
%setup -c

%build

%install
install -d $RPM_BUILD_ROOT/%{_bindir}
install -d $RPM_BUILD_ROOT/%{_libexecdir}/gvisor
install -d $RPM_BUILD_ROOT/etc/containerd
install -m 0755 -t $RPM_BUILD_ROOT/%{_bindir} runsc containerd-shim-runsc-v1
install -d $RPM_BUILD_ROOT/%{_bindir}/gvisor-bin
install -m 0755 -t $RPM_BUILD_ROOT/%{_bindir}/gvisor-bin gvisor-bin/*
install -m 0755 -t $RPM_BUILD_ROOT/%{_libexecdir}/gvisor gvisor_config_containerd.sh
install -m 0644 -t $RPM_BUILD_ROOT/%{_libexecdir}/gvisor gvisor_config_containerd.py
cp -a vendor $RPM_BUILD_ROOT/%{_libexecdir}/gvisor/vendor
install -m 0644 seccheck-falco.json $RPM_BUILD_ROOT/etc/containerd/seccheck.json

%clean
rm -rf $RPM_BUILD_ROOT

%post
# Configure containerd to use gVisor sandbox-runtime.
# Scriptlet failure must fail the rpm transaction.
if [ ! -x %{_libexecdir}/gvisor/gvisor_config_containerd.sh ]; then
    echo "FATAL: gvisor_config_containerd.sh not found or not executable." >&2
    exit 1
fi
%{_libexecdir}/gvisor/gvisor_config_containerd.sh

%preun
# No preun actions needed

%postun
# No postun actions needed

%files
%{_bindir}/runsc
%{_bindir}/containerd-shim-runsc-v1
%{_bindir}/gvisor-bin/
%{_libexecdir}/gvisor/gvisor_config_containerd.sh
%{_libexecdir}/gvisor/gvisor_config_containerd.py
%{_libexecdir}/gvisor/vendor/
/etc/containerd/seccheck.json
