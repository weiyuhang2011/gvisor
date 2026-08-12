#!/bin/bash

set -ex

# Parse arguments.
NO_DOCKER=false
for arg in "$@"; do
  case "$arg" in
    --no-docker)
      NO_DOCKER=true
      ;;
  esac
done

VERSION=$(git describe --dirty --always --tags --abbrev=12 | sed 's/-/./g')
BASEDIR=$(dirname "$0")
BUILDPATH=${BASEDIR}/build
INSTALLER_IMAGE="mirrors.tencent.com/gvisor/gvisor-installer:${VERSION}"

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

# Compile binaries.
mkdir -p ${BUILDPATH}
rm -rf ${BUILDPATH}/*
DEBUG_BAZEL_OPTIONS="--strip=never"
make copy OPTIONS="${DEBUG_BAZEL_OPTIONS}" TARGETS=//:release DESTINATION=${BUILDPATH}

# Keep only sidecars required to boot a sandbox under STRICT (gvisor_sentry + prewarmer).
rm -f ${BUILDPATH}/gvisor-bin/runsc-metric-server ${BUILDPATH}/gvisor-bin/checkpointgofer

# Copy configure script
cp ${BASEDIR}/gvisor_config_containerd.sh ${BUILDPATH}/
sed -i "s|INSTALLER_IMAGE|${INSTALLER_IMAGE}|" ${BUILDPATH}/gvisor_config_containerd.sh
cp ${BASEDIR}/gvisor_config_containerd.py ${BUILDPATH}/
cp ${BASEDIR}/seccheck-falco.json ${BUILDPATH}/

# Build RPM.
temp_dir_name=$(mktemp_or_die -d /tmp/gvisor.XXXXXXXX)
trap "rm -rf ${temp_dir_name}" EXIT HUP TERM
mkdir -p ${temp_dir_name}/{BUILD,RPMS,SRPMS,SPECS,SOURCES}
cp ${BASEDIR}/gvisor.spec ${temp_dir_name}/SPECS/
tar -zcf ${temp_dir_name}/SOURCES/gvisor.tar.gz -C${BUILDPATH} .
rpmbuild --define "_topdir ${temp_dir_name}" --define "version ${VERSION}" -ba ${temp_dir_name}/SPECS/gvisor.spec
cp ${temp_dir_name}/RPMS/x86_64/* .

# Docker build.
if [[ "${NO_DOCKER}" != "true" ]]; then
  docker build --network=host -t "${INSTALLER_IMAGE}" -f ${BASEDIR}/Dockerfile.installer .
  docker push ${INSTALLER_IMAGE}
fi
