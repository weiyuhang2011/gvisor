#!/usr/bin/python3

import os
import sys
import re
import datetime
import argparse

# toml is vendored beside this file so install does not pull an image.
_vendor = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor")
if _vendor not in sys.path:
    sys.path.insert(0, _vendor)
import toml
from toml.decoder import InlineTableDict

CONTAINERD_CONFIG: str = "/etc/containerd/config.toml"
SANDBOX_RUNTIME_CONFIG: str = "/etc/containerd/sandbox-runtime-gvisor.toml"
SANDBOX_RUNTIME_GPU_CONFIG: str = "/etc/containerd/sandbox-runtime-gvisor-gpu.toml"
RUNTIME_TYPE: str = "io.containerd.runsc.v1"
RUNTIME_OPTS: str = "io.containerd.runsc.v1.options"
CONFIG_SUFFIX: str = ".old"

# Sandbox runtime configuration file content (CPU-only gVisor)
SANDBOX_RUNTIME_CONFIG_CONTENT = """binary_name = "/usr/bin/runb"
[runsc_config]
  platform = "systrap"
  systrap-subprocess-pool-ttl = "60s"
  signal-unkillable-policy = "linux"
  allow-flag-override = "true"
  net-raw = "true"
  allow-suid = "true"
  allow-packet-socket-write = "true"
  allow-connected-on-save = "true"
  pod-init-config = "/etc/containerd/seccheck.json"
  file-access = "exclusive"
  file-access-mounts = "exclusive"
  panic-signal = "12"
"""

# Sandbox runtime configuration file content with nvproxy (GPU + gVisor)
SANDBOX_RUNTIME_GPU_CONFIG_CONTENT = """binary_name = "/usr/bin/runb"
[runsc_config]
  platform = "systrap"
  systrap-subprocess-pool-ttl = "60s"
  signal-unkillable-policy = "linux"
  nvproxy = "true"
  nvproxy-docker = "true"
  nvproxy-allowed-driver-capabilities = "utility,compute,video,graphics"
  allow-flag-override = "true"
  net-raw = "true"
  allow-suid = "true"
  allow-packet-socket-write = "true"
  allow-connected-on-save = "true"
  pod-init-config = "/etc/containerd/seccheck.json"
  file-access = "exclusive"
  file-access-mounts = "exclusive"
  panic-signal = "12"
"""

runsc_runtimes = {
    "sandbox-runtime-gvisor": {
        "runtime_type" :RUNTIME_TYPE,
        "pod_annotations": ["*", "*/*"],
        "options": {
            "TypeUrl" : RUNTIME_OPTS,
            "ConfigPath" : SANDBOX_RUNTIME_CONFIG
        },
    },
    "sandbox-runtime-gvisor-gpu": {
        "runtime_type" : RUNTIME_TYPE,
        "pod_annotations": ["*", "*/*"],
        "options": {
            "TypeUrl" : RUNTIME_OPTS,
            "ConfigPath" : SANDBOX_RUNTIME_GPU_CONFIG
        },
    },
}

# Map of runtime config file path to its expected content
runsc_runtime_configs = {
    SANDBOX_RUNTIME_CONFIG: SANDBOX_RUNTIME_CONFIG_CONTENT,
    SANDBOX_RUNTIME_GPU_CONFIG: SANDBOX_RUNTIME_GPU_CONFIG_CONTENT,
}

# --- from https://github.com/uiri/toml/blob/master/toml/encoder.py
def _determine_indent(sup):
    # determine indent
    indent_num = re.sub(r'\".*\"', "", sup).count('.')
    indent: str = ""
    for _ in range(0, indent_num):
        indent += "  "
    return indent

def _dump_str(v):
    if sys.version_info < (3,) and hasattr(v, 'decode') and isinstance(v, str):
        v = v.decode('utf-8')
    v = "%r" % v
    if v[0] == 'u':
        v = v[1:]
    singlequote = v.startswith("'")
    if singlequote or v.startswith('"'):
        v = v[1:-1]
    if singlequote:
        v = v.replace("\\'", "'")
        v = v.replace('"', '\\"')
    v = v.split("\\x")
    while len(v) > 1:
        i = -1
        if not v[0]:
            v = v[1:]
        v[0] = v[0].replace("\\\\", "\\")
        # No, I don't know why != works and == breaks
        joinx = v[0][i] != "\\"
        while v[0][:i] and v[0][i] == "\\":
            joinx = not joinx
            i -= 1
        if joinx:
            joiner = "x"
        else:
            joiner = "u00"
        v = [v[0] + joiner + v[1]] + v[2:]
    return str('"' + v[0] + '"')

class TomlEmbededEncoder(toml.TomlEncoder):
    def dump_non_dictory(self, o, sup, qsection, indent):
        arraystr: str = ""
        retstr: str = ""
        arrayoftables = False
        if isinstance(o, list):
            for a in o:
                if isinstance(a, dict):
                    arrayoftables = True
        if arrayoftables:
            arraystr = self.dump_table_array(o, sup, qsection)
        else:
            if o is not None:
                retstr = (indent + qsection + " = " +
                           str(self.dump_value(o)) + '\n')
        return  arraystr, retstr

    def dump_table_array(self, o, sup, qsection):
        arraystr: str = ""
        for a in o:
            arraytabstr = "\n"
            arraystr += "[[" + sup + qsection + "]]\n"
            s, d = self.dump_sections(a, sup + qsection)
            if s:
                if s[0] == "[":
                    arraytabstr += s
                else:
                    arraystr += s
            while d:
                newd = self._dict()
                for dsec in d:
                    s1, d1 = self.dump_sections(d[dsec], sup +
                                                qsection + "." +
                                                dsec)
                    if s1:
                        arraytabstr += ("[" + sup + qsection +
                                        "." + dsec + "]\n")
                        arraytabstr += s1
                    for s1 in d1:
                        newd[dsec + "." + s1] = d1[s1]
                d = newd
            arraystr += arraytabstr
        return arraystr

    def dump_sections(self, o, sup):
        retstr: str = ""
        if sup != "" and sup[-1] != ".":
            sup += '.'
        indent = _determine_indent(sup)
        retdict = self._dict()
        arraystr: str = ""
        for section in o:
            section = str(section)
            qsection = section
            if not re.match(r'^[A-Za-z0-9_-]+$', section):
                qsection = _dump_str(section)
            if not isinstance(o[section], dict):
                arr, ret = self.dump_non_dictory(o[section], sup, qsection, indent)
                arraystr += arr
                retstr += ret
            elif self.preserve and isinstance(o[section], InlineTableDict):
                retstr += (indent + qsection + " = " +
                           self.dump_inline_table(o[section]))
            else:
                new_sec: str = section
                if "." in section:
                    new_sec = "\"" + section + "\""
                s, _ = self.dump_sections(o[section], sup + new_sec)
                arraystr += indent + "[" + sup + new_sec + "]\n"
                arraystr += s
        retstr += arraystr
        return (retstr, retdict)

# --- from https://github.com/uiri/toml/blob/master/toml/encoder.py end
def create_sandbox_runtime_toml(config_path, config_content):
    """Create or update a sandbox runtime shim configuration file.

    Idempotent: skips write if existing file content matches.
    Uses atomic write (temp file + rename) to avoid partial writes.

    Args:
        config_path: Absolute path to the shim toml file.
        config_content: Expected file content string.

    Returns:
        (success: bool, changed: bool)
    """
    try:
        # Check if file already exists and has correct content
        if os.path.isfile(config_path):
            with open(config_path, 'r') as f:
                existing_content = f.read()
            if existing_content.strip() == config_content.strip():
                print("%s is latest, leave it unchanged" % (config_path))
                return True, False

        # Atomic write: write to temp file first, then rename
        suffix = datetime.datetime.now().strftime("%y%m%d_%H%M%S")
        tmpfile = "-".join([config_path, suffix])
        with open(tmpfile, 'w') as f:
            f.write(config_content)
        os.rename(tmpfile, config_path)
        print("sandbox runtime config changes saved to %s" % (config_path))
        return True, True
    except Exception as e:
        print("Error creating %s: %s" % (config_path, str(e)))
        if 'tmpfile' in locals() and os.path.isfile(tmpfile):
            os.remove(tmpfile)
        return False, False

def save_cfg(cfg: dict, path: str) -> bool:  # save cfg to path
    # tmpfile
    suffix: str = datetime.datetime.now().strftime("%y%m%d_%H%M%S")
    tmpfile: str = "-".join([path, suffix])
    try:
        with open(tmpfile, 'w+') as f:
            toml.dump(cfg, f, TomlEmbededEncoder(cfg.__class__))
    except Exception as e:
        print("failed to write tmp config file %s: %s" % (tmpfile, e))
        if os.path.isfile(tmpfile):
            os.remove(tmpfile)
        return False
    # oldfile
    old_cfg: str = path+CONFIG_SUFFIX
    if os.path.isfile(old_cfg):
        os.remove(old_cfg)
    try:
        os.rename(path, old_cfg)
    except OSError as err:
        print("failed to backup config file %s: %s" % (path, err))
        os.remove(tmpfile)
        return False
    try:
        os.rename(tmpfile, path)
    except OSError as err:
        print("failed to rename tmp config file, try to recover: %s" % err)
        try:
            os.rename(old_cfg, path)
        except OSError as recover_err:
            print("failed to recover config file: %s" % recover_err)
        if os.path.isfile(tmpfile):
            os.remove(tmpfile)
        return False
    return True

def _deep_merge(dst: dict, src: dict) -> None:
    """Merge src into dst in place, recursing into nested dicts.

    Mirrors _is_subset's semantics: only keys present in src are touched,
    so extra fields already in dst (e.g. added by other tooling) survive.
    """
    for key, value in src.items():
        if isinstance(value, dict) and isinstance(dst.get(key), dict):
            _deep_merge(dst[key], value)
        else:
            dst[key] = value

def _is_subset(expected: dict, actual: dict) -> bool:
    """Check if all keys/values in expected exist and match in actual (recursive)."""
    for key, value in expected.items():
        if key not in actual:
            return False
        if isinstance(value, dict) and isinstance(actual[key], dict):
            if not _is_subset(value, actual[key]):
                return False
        elif isinstance(value, list) and isinstance(actual[key], list):
            if sorted(str(v) for v in value) != sorted(str(v) for v in actual[key]):
                return False
        elif actual[key] != value:
            return False
    return True

def load_and_modify_containerd_toml(path: str) -> tuple:
    try:
        with open(path, "r") as f:
            cfg: dict = toml.load(f)
    except PermissionError as e:
        print("permission denied reading %s: %s" % (path, e))
        sys.exit(1)
    except toml.TomlDecodeError as e:
        print("failed to parse %s as TOML: %s" % (path, e))
        sys.exit(1)
    except Exception as e:
        print("failed to read %s: %s" % (path, e))
        sys.exit(1)
    changed: bool = False
    runtimes: dict = {}
    try:
        version = cfg["version"]
    except KeyError:
        version = 1
    if version < 2:
        print("unsupported version of containerd config, please update containerd to > v1.3.0")
        sys.exit(1)
    # The CRI runtime config lives under a different plugin depending on the
    # config version: "io.containerd.grpc.v1.cri" for version 2, and
    # "io.containerd.cri.v1.runtime" for version 3+ (containerd 2.x). Prefer the
    # key matching the version, then fall back to the other.
    cri_plugin_keys = ["io.containerd.cri.v1.runtime", "io.containerd.grpc.v1.cri"]
    if version < 3:
        cri_plugin_keys.reverse()
    containerd_config = None
    for key in cri_plugin_keys:
        try:
            candidate = cfg["plugins"][key]["containerd"]
        except (KeyError, TypeError):
            continue
        # Prefer a section that already lists runtimes; keep the first existing
        # section as a fallback to create the runtimes table in.
        if containerd_config is None:
            containerd_config = candidate
        if candidate.get("runtimes"):
            containerd_config = candidate
            break
    if containerd_config is None:
        print("no CRI runtime config found under io.containerd.cri.v1.runtime or io.containerd.grpc.v1.cri")
        print("try 'containerd config dump >/etc/containerd/config.toml' and rerun this script")
        sys.exit(1)
    runtimes = containerd_config.setdefault("runtimes", {})

    # Check if any runtime needs to be added or updated.
    # Use subset matching: only check if the target fields are correctly set,
    # because 'containerd config dump' adds many extra default fields that
    # we don't care about (e.g. base_runtime_spec, cni_conf_dir, etc.).
    for runtime_name, runtime_config in runsc_runtimes.items():
        if runtime_name not in runtimes:
            # Runtime doesn't exist, need to add it
            changed = True
            runtimes[runtime_name] = runtime_config
        else:
            # Runtime exists, check if our target fields match
            existing = runtimes[runtime_name]
            if not _is_subset(runtime_config, existing):
                changed = True
                _deep_merge(existing, runtime_config)

    # `containerd config dump` can carry legacy short-form disabled plugin names
    # (e.g. "restart") that containerd 2.x rejects as invalid plugin URIs, which
    # would stop it from starting. Drop any entry that is not a full URI.
    disabled = cfg.get("disabled_plugins")
    if disabled:
        kept = [p for p in disabled if len(p.split(".")) >= 4]
        if kept != disabled:
            cfg["disabled_plugins"] = kept
            changed = True

    return cfg, changed

def render_runtime_config(content: str, kubelet_root_dir: str, panic_log_dir: str = "") -> str:
    """Inject kubelet root and panic-log settings into a runtime config."""
    panic_path = panic_log_dir.rstrip("/") + "/panic.%TIMESTAMP%.%ID%.log"
    out = []
    for line in content.split("\n"):
        out.append(line)
        if kubelet_root_dir and line.startswith("binary_name"):
            out.append('kubelet_root_dir = "%s"' % kubelet_root_dir)
        if panic_log_dir and line.strip() == "[runsc_config]":
            out.append('  panic-log = "%s"' % panic_path)
    return "\n".join(out)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument('--containerd-config', type=str, help="config path, default: " + CONTAINERD_CONFIG, nargs = '?', default = CONTAINERD_CONFIG)
    parser.add_argument('--kubelet-root-dir', type=str, default="/data/var/lib/kubelet",
                        help="kubelet --root-dir; defaults to /data/var/lib/kubelet.")
    parser.add_argument('--panic-log-dir', type=str, default="",
                        help="directory for centralized gVisor panic logs; when set, a "
                             "panic-log entry is injected into every runsc runtime config. "
                             "The host installer resolves this to the kubelet data disk.")
    parser.add_argument('--config-dir', type=str, default="",
                        help="stage config.toml and runtime toml files in this directory. "
                             "Paths embedded in containerd config stay under /etc/containerd.")
    args = parser.parse_args()

    if args.config_dir:
        containerd_config = os.path.join(args.config_dir, "config.toml")
        runtime_configs = {}
        for cfg_path, cfg_content in runsc_runtime_configs.items():
            staged = os.path.join(args.config_dir, os.path.basename(cfg_path))
            runtime_configs[staged] = cfg_content
    else:
        containerd_config = args.containerd_config
        runtime_configs = runsc_runtime_configs

    sandbox_changed = False
    for cfg_path, cfg_content in runtime_configs.items():
        rendered = render_runtime_config(cfg_content, args.kubelet_root_dir, args.panic_log_dir)
        success, changed = create_sandbox_runtime_toml(cfg_path, rendered)
        if not success:
            print("Failed to create sandbox runtime toml: %s" % cfg_path)
            sys.exit(1)
        if changed:
            sandbox_changed = True
    
    if not os.path.isfile(containerd_config):
        print("No %s found, aborting" % (containerd_config))
        sys.exit(1)
    
    cfg, containerd_changed = load_and_modify_containerd_toml(containerd_config)
    if containerd_changed:
        if not save_cfg(cfg, containerd_config):
            print("Failed to save containerd config")
            sys.exit(1)
        print("containerd config changes saved to %s" % (containerd_config))
    else:
        print("%s is latest, leave it unchanged" % (containerd_config))
    
    # Only containerd config changes require a restart.
    # sandbox-runtime-gvisor.toml is read by the shim at container creation time,
    # not at containerd startup, so its changes take effect without a restart.
    if containerd_changed:
        print("RESTART_NEEDED")
