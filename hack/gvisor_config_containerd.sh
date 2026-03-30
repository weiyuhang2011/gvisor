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
        if ctr images pull "${image}"; then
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
pull_image INSTALLER_IMAGE
ctr c rm gvisor-installer 2>/dev/null || true
ctr run \
  --rm \
  --mount \
  type=bind,src="${temp_dir_name}",dst=/etc/containerd,options=rbind:rw \
  INSTALLER_IMAGE \
  gvisor-installer \
  python3 /gvisor_config_containerd.py "$@"

# Apply the modified config
mv "${temp_dir_name}/config.toml" /etc/containerd/
mv "${temp_dir_name}/sandbox-runtime-gvisor.toml" /etc/containerd/