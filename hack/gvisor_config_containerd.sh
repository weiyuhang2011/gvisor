#!/usr/bin/env bash

set -e

export PATH=$PATH:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin

# Print an error message and die with the passed error code.
die() {
    # $1 = error code to return with
    # rest = strings to print before we exit.
    ret=$1
    shift
    error "$@"
    [[ $die_is_fatal = yes ]] && exit $ret || return $ret
}

mktemp_or_die() {
    local t
    t=$(mktemp "$@") && echo "$t" && return
    [[ $* = *-d* ]] && die 1 $"Unable to make temporary directory"
    die 1 "Unable to make temporary file."
}

temp_dir_name=$(mktemp_or_die -d /tmp/gvisor-install.XXXXXXXX)
trap "rm -rf ${temp_dir_name}" EXIT HUP TERM
# do NOT redirect dump output to /etc/containerd/config.toml, the final content will be modified to the default
# containerd config somehow, which means all settings in original /etc/containerd/config.toml will be lost
containerd config dump > ${temp_dir_name}/config.toml
cp ${temp_dir_name}/config.toml /etc/containerd/config.toml.old
ctr images pull INSTALLER_IMAGE
ctr c rm gvisor-installer 2>/dev/null || echo
ctr run \
  --rm \
  --mount \
  type=bind,src=${temp_dir_name},dst=/etc/containerd,options=rbind:rw \
  INSTALLER_IMAGE \
  gvisor-installer \
  python3 /gvisor_config_containerd.py $@

# Apply the modified config
mv ${temp_dir_name}/config.toml /etc/containerd/
mv ${temp_dir_name}/sandbox-runtime-gvisor.toml /etc/containerd/