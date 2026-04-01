#!/usr/bin/env bash

set -e

export PATH=$PATH:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin

# Print an error message and exit with the passed error code.
die() {
    # $1 = error code to return with
    # rest = strings to print before we exit.
    ret=$1
    shift
    echo "FATAL: $*" >&2
    exit "$ret"
}

mktemp_or_die() {
    local t
    t=$(mktemp "$@") && echo "$t" && return
    [[ $* = *-d* ]] && die 1 "Unable to make temporary directory"
    die 1 "Unable to make temporary file."
}

# Pull image with retry and exponential backoff.
pull_image() {
    local image=$1
    local max_retries=3
    local wait=5

    local attempt
    for attempt in $(seq 1 "${max_retries}"); do
        echo "Pulling image ${image} (attempt ${attempt}/${max_retries})..."
        if ctr -n k8s.io images pull "${image}"; then
            echo "Successfully pulled ${image}."
            return 0
        fi
        if [ "${attempt}" -lt "${max_retries}" ]; then
            echo "Pull failed, retrying in ${wait}s..." >&2
            sleep "${wait}"
            wait=$((wait * 2))
        fi
    done
    die 1 "Failed to pull image ${image} after ${max_retries} attempts."
}

temp_dir_name=$(mktemp_or_die -d /tmp/gvisor-install.XXXXXXXX)
trap "rm -rf ${temp_dir_name}" EXIT HUP TERM
# do NOT redirect dump output to /etc/containerd/config.toml, the final content will be modified to the default
# containerd config somehow, which means all settings in original /etc/containerd/config.toml will be lost
containerd config dump > "${temp_dir_name}/config.toml"
cp "${temp_dir_name}/config.toml" /etc/containerd/config.toml.old
# Copy existing sandbox-runtime-gvisor.toml to temp dir so the Python script
# can detect unchanged content and avoid unnecessary RESTART_NEEDED.
if [ -f /etc/containerd/sandbox-runtime-gvisor.toml ]; then
    cp /etc/containerd/sandbox-runtime-gvisor.toml "${temp_dir_name}/"
fi
pull_image INSTALLER_IMAGE

# Clean up any stale gvisor-installer containers from previous runs.
cleanup_stale_containers() {
    local stale
    stale=$(ctr -n k8s.io c ls -q 2>/dev/null | grep '^gvisor-installer' || true)
    if [ -z "${stale}" ]; then
        return 0
    fi
    echo "Cleaning up stale gvisor-installer containers..."
    for c in ${stale}; do
        echo "  Removing ${c}..."
        ctr -n k8s.io t kill "${c}" --signal SIGKILL 2>/dev/null || true
        ctr -n k8s.io t delete "${c}" --force 2>/dev/null || true
        ctr -n k8s.io c rm "${c}" 2>/dev/null || true
    done
}
cleanup_stale_containers

installer_name="gvisor-installer-$(date +%s)-$$"

# Run the installer container.
# Exit codes: 0 = success, non-zero = error.
# The Python script prints "RESTART_NEEDED" to stdout when config is modified.
ctr -n k8s.io run \
  --rm \
  --mount \
  type=bind,src="${temp_dir_name}",dst=/etc/containerd,options=rbind:rw \
  INSTALLER_IMAGE \
  "${installer_name}" \
  python3 /gvisor_config_containerd.py "$@" \
  || die 1 "gvisor config installer failed."

# Always apply config files (idempotent when unchanged).
mv "${temp_dir_name}/config.toml" /etc/containerd/
mv "${temp_dir_name}/sandbox-runtime-gvisor.toml" /etc/containerd/
mv "${temp_dir_name}/sandbox-runtime-gvisor-gpu.toml" /etc/containerd/