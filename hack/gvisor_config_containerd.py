#!/usr/bin/python3

import os
import sys
import re
import io
import datetime
import argparse

import toml
from toml.decoder import InlineTableDict

CONTAINERD_CONFIG: str = "/etc/containerd/config.toml"
SANDBOX_RUNTIME_CONFIG: str = "/etc/containerd/sandbox-runtime-gvisor.toml"
RUNTIME_TYPE: str = "io.containerd.runsc.v1"
RUNTIME_OPTS: str = "io.containerd.runsc.v1.options"
CONFIG_SUFIX: str = ".old"

# Sandbox runtime configuration file content
SANDBOX_RUNTIME_CONFIG_CONTENT = """binary_name = "/usr/bin/runb"
[runsc_config]
  platform = "systrap"
  network = "host"
  allow-flag-override = "true"
  net-raw = "true"
  allow-suid = "true"
  file-access = "exclusive"
  file-access-mounts = "exclusive"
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
            arraystr = self.dump_table_array(self, o, sup, qsection)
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
                new_sec: str = section;
                if "." in section:
                    new_sec = "\"" + section + "\""
                s, _ = self.dump_sections(o[section], sup + new_sec)
                arraystr += indent + "[" + sup + new_sec + "]\n"
                arraystr += s
        retstr += arraystr
        return (retstr, retdict)

# --- from https://github.com/uiri/toml/blob/master/toml/encoder.py end
def create_sandbox_runtime_toml():
    try:
        # Check if file already exists and has correct content
        if os.path.isfile(SANDBOX_RUNTIME_CONFIG):
            with open(SANDBOX_RUNTIME_CONFIG, 'r') as f:
                existing_content = f.read()
            if existing_content.strip() == SANDBOX_RUNTIME_CONFIG_CONTENT.strip():
                print("%s is latest, leave it unchanged" % (SANDBOX_RUNTIME_CONFIG))
                return True
        
        # Create the file
        with open(SANDBOX_RUNTIME_CONFIG, 'w') as f:
            f.write(SANDBOX_RUNTIME_CONFIG_CONTENT)
        print("sandbox runtime config changes saved to %s" % (SANDBOX_RUNTIME_CONFIG))
        return True
    except Exception as e:
        print(f"Error creating {SANDBOX_RUNTIME_CONFIG}: {str(e)}")
        return False

def save_cfg(cfg: dict, path: str):  # save cfg to path
    # tmpfile
    suffix: str = datetime.datetime.now().strftime("%y%m%d_%H%M%S")
    tmpfile: str = "-".join([path, suffix])
    f: io.TextIOWrapper = open(tmpfile, 'w+')
    toml.dump(cfg, f, TomlEmbededEncoder(cfg.__class__))
    #tomli_w.dump(cfg, f)
    f.close()
    # oldfile
    old_cfg: str = path+CONFIG_SUFIX
    if os.path.isfile(old_cfg):
        os.remove(old_cfg)
    #rename
    os.rename(path, old_cfg)
    try:
        os.rename(tmpfile, path)
    except OSError as err:
        print("failed, try to recover file", err)
        os.rename(old_cfg, path)
        os.remove(tmpfile)

def load_and_modify_containerd_toml(path: str) -> dict:
    f: io.TextIOWrapper = open(path, "r")
    cfg: dict = toml.load(f)
    changed: bool = False
    f.close()
    runtimes: dict = {}
    try:
        version = cfg["version"]
    except KeyError:
        version = 1
    if version != 2:
        print("unsupported version of containerd config, please update containerd to > v1.3.0")
        exit(-1)
    try:
        containerd_config = cfg["plugins"]["io.containerd.grpc.v1.cri"]["containerd"]
        runtimes = containerd_config["runtimes"]
    except KeyError:
        print("no excepted config of v2 verion exist")
        print("try 'containerd config dump >/etc/containerd/config.toml' and rerun this script")
        exit(-1)

    # Check if any runtime needs to be added or updated
    for runtime_name, runtime_config in runsc_runtimes.items():
        if runtime_name not in runtimes:
            # Runtime doesn't exist, need to add it
            changed = True
            runtimes[runtime_name] = runtime_config
        else:
            # Runtime exists, check if configuration is different
            existing_runtime_config = runtimes[runtime_name]
            if existing_runtime_config != runtime_config:
                changed = True
                runtimes[runtime_name] = runtime_config

    return cfg, changed

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument('--containerd-config', type=str, help="config path, default: " + CONTAINERD_CONFIG, nargs = '?', default = CONTAINERD_CONFIG)
    args = parser.parse_args()
    
    if not create_sandbox_runtime_toml():
        print("Failed to create sandbox runtime toml")
        exit(1)
    
    if not os.path.isfile(args.containerd_config):
        print("No %s found, aborting" % (args.containerd_config))
        sys.exit(1)
    
    cfg, changed = load_and_modify_containerd_toml(args.containerd_config)
    if changed:
        save_cfg(cfg, args.containerd_config)
        print("containerd config changes saved to %s" % (args.containerd_config))
    else:
        print("%s is latest, leave it unchanged" % (args.containerd_config))
