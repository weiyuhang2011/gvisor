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

# Detect the kubelet root dir and pass it to the config script.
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

script_dir=$(cd "$(dirname "$0")" && pwd)
if ! command -v python3 >/dev/null 2>&1; then
    die 1 "python3 is required to configure containerd."
fi
python3 "${script_dir}/gvisor_config_containerd.py" \
  --config-dir "${temp_dir_name}" \
  "${kubelet_args[@]}" "${panic_args[@]}" "$@" \
  || die 1 "gvisor config installer failed."

# Runtime files first. config.toml's ConfigPath points at them, so they
# must already be in place when that file is replaced.
mv "${temp_dir_name}/sandbox-runtime-gvisor.toml" /etc/containerd/
mv "${temp_dir_name}/sandbox-runtime-gvisor-gpu.toml" /etc/containerd/
mv "${temp_dir_name}/config.toml" /etc/containerd/
