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

# Extract the kubelet --root-dir value from a stream of shell-like text.
# Reads stdin (already comment-stripped, space-separated), prints the last
# match (later drop-ins / overrides win) or nothing.
extract_root_dir() {
    grep -oE -- '--root-dir[=[:space:]]+[^[:space:]"'\'']+' \
        | tail -1 \
        | sed -E 's/--root-dir[=[:space:]]+//'
}

# Detect the kubelet root directory (the value of kubelet --root-dir).
# Priority: systemd unit + drop-ins -> direct unit files -> kubelet process.
# Prints the detected dir, or nothing if kubelet uses the default.
detect_kubelet_root_dir() {
    local dir=""

    # 1. systemd config: `systemctl cat` merges kubelet.service and its
    #    drop-ins (e.g. .../kubelet.service.d/10-kubeadm.conf) in override order.
    #    --root-dir may sit directly in ExecStart or inside an Environment= var
    #    (e.g. KUBELET_EXTRA_ARGS); comment stripping drops commented samples.
    #    Also follow EnvironmentFile=- directives to catch root-dir hidden behind
    #    variable expansion (e.g. ROOT_DIR="--root-dir=/data1/kubelet").
    if command -v systemctl >/dev/null 2>&1; then
        unit_text=$(systemctl cat kubelet 2>/dev/null | sed 's/#.*//')
        dir=$(echo "${unit_text}" | extract_root_dir)
        if [ -z "${dir}" ]; then
            for envf in $(echo "${unit_text}" | sed -n 's/^EnvironmentFile=-//p' | tr -d '"'); do
                [ -f "${envf}" ] && dir=$(sed 's/#.*//' "${envf}" | extract_root_dir) && break
            done
        fi
    fi

    # 2. Fallback: read the unit and drop-in files directly (systemctl absent).
    if [ -z "${dir}" ]; then
        dir=$(cat /usr/lib/systemd/system/kubelet.service \
                  /etc/systemd/system/kubelet.service \
                  /usr/lib/systemd/system/kubelet.service.d/*.conf \
                  /etc/systemd/system/kubelet.service.d/*.conf \
                  /etc/kubernetes/kubelet 2>/dev/null \
              | sed 's/#.*//' | extract_root_dir)
    fi

    # 3. Last resort: the running kubelet's cmdline holds the effective value
    #    (systemd has already expanded any Environment= variables).
    if [ -z "${dir}" ]; then
        local pid
        pid=$(pgrep -x kubelet 2>/dev/null | head -1)
        if [ -n "${pid}" ] && [ -r "/proc/${pid}/cmdline" ]; then
            dir=$(tr '\0' ' ' < "/proc/${pid}/cmdline" | extract_root_dir)
        fi
    fi

    echo "${dir}"
}

temp_dir_name=$(mktemp_or_die -d /tmp/gvisor-install.XXXXXXXX)
trap "rm -rf ${temp_dir_name}" EXIT HUP TERM
# do NOT redirect dump output to /etc/containerd/config.toml, the final content will be modified to the default
# containerd config somehow, which means all settings in original /etc/containerd/config.toml will be lost
containerd config dump > "${temp_dir_name}/config.toml"
cp "${temp_dir_name}/config.toml" /etc/containerd/config.toml.old
# Copy existing CPU/GPU runtime configs so the Python script can detect
# unchanged content and avoid unnecessary RESTART_NEEDED.
for runtime_cfg in sandbox-runtime-gvisor.toml sandbox-runtime-gvisor-gpu.toml; do
    if [ -f "/etc/containerd/${runtime_cfg}" ]; then
        cp "/etc/containerd/${runtime_cfg}" "${temp_dir_name}/"
    fi
done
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

# Detect the kubelet root dir on the host (the installer container cannot see
# the host's systemd/kubelet) and pass it to the in-container Python script.
kubelet_root_dir=$(detect_kubelet_root_dir)
kubelet_args=()
if [ -n "${kubelet_root_dir}" ]; then
    echo "Detected kubelet root dir: ${kubelet_root_dir}"
else
    kubelet_root_dir="/data/var/lib/kubelet"
    echo "kubelet root dir not detected, using default: ${kubelet_root_dir}"
fi
kubelet_args=(--kubelet-root-dir "${kubelet_root_dir}")

# Put panic logs at the root of the kubelet data disk. If findmnt fails, use
# the first directory in kubelet root-dir (e.g. /data/var/lib/kubelet -> /data).
mount_point=$(findmnt --first-only -n -o TARGET -T "${kubelet_root_dir}" 2>/dev/null || true)
if [ -z "${mount_point}" ]; then
    mount_point="${kubelet_root_dir#/}"
    mount_point="/${mount_point%%/*}"
    echo "WARN: findmnt failed for '${kubelet_root_dir}', falling back to '${mount_point}'" >&2
fi
panic_log_dir="${mount_point%/}/gvisor/logs/panics"
echo "gVisor panic logs will be stored under: ${panic_log_dir}"
panic_args=(--panic-log-dir "${panic_log_dir}")

# Run the installer container.
# Exit codes: 0 = success, non-zero = error.
# The Python script prints "RESTART_NEEDED" to stdout when config is modified.
ctr -n k8s.io run \
  --rm \
  --mount \
  type=bind,src="${temp_dir_name}",dst=/etc/containerd,options=rbind:rw \
  INSTALLER_IMAGE \
  "${installer_name}" \
  python3 /gvisor_config_containerd.py "${kubelet_args[@]}" "${panic_args[@]}" "$@" \
  || die 1 "gvisor config installer failed."

# Always apply config files (idempotent when unchanged).
mv "${temp_dir_name}/config.toml" /etc/containerd/
mv "${temp_dir_name}/sandbox-runtime-gvisor.toml" /etc/containerd/
mv "${temp_dir_name}/sandbox-runtime-gvisor-gpu.toml" /etc/containerd/