#!/bin/bash
# Uploads a gVisor RPM to sandbox-runtime-agent COS sites.
# Restore downloads runsc from <storage_root>/<release_dir>/ in the node's
# own bucket and only falls back to the mirror when that is missing.

set -euo pipefail

usage() {
  cat <<EOF
Usage: $0 -s SITE [-s SITE ...] [-r RPM] [-d RELEASE_DIR]

  -s, --site SITE           "bucket endpoint storage_root secret_id secret_key",
                            endpoint without scheme; repeat for each site
  -r, --rpm PATH            RPM to upload (default: the one \`make rpm\` built
                            for HEAD, <repo>/gvisor-<version>-1.x86_64.rpm)
  -d, --release-dir DIR     must match cos.release_dir in the
                            sandbox-runtime-agent config
                            (default: runtimes/gvisor/releases)
  -h, --help                show this help
EOF
}

dbg() { printf 'debug: %s\n' "$*" >&2; }

RELEASE_DIR=runtimes/gvisor/releases
RPM=
SITES=()
opts=$(getopt -o s:r:d:h -l site:,rpm:,release-dir:,help -n "$0" -- "$@") || { usage >&2; exit 1; }
eval set -- "$opts"
while true; do
  case "$1" in
    -s | --site) SITES+=("$2"); shift 2 ;;
    -r | --rpm) RPM=$2; shift 2 ;;
    -d | --release-dir) RELEASE_DIR=$2; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    --) shift; break ;;
  esac
done
if [[ $# -gt 0 ]]; then
  echo "unexpected argument: $1 (sites are passed with -s/--site)" >&2
  usage >&2
  exit 1
fi
if [[ ${#SITES[@]} -eq 0 ]]; then
  echo "at least one -s/--site is required" >&2
  usage >&2
  exit 1
fi

if [[ -z "$RPM" ]]; then
  VERSION=$(git describe --dirty --always --tags --abbrev=12 | sed 's/-/./g')
  RPM="$(git rev-parse --show-toplevel)/gvisor-${VERSION}-1.x86_64.rpm"
fi
[[ -f "$RPM" ]] || { echo "RPM not found: ${RPM} (cwd $(pwd); run after make rpm or pass -r)" >&2; exit 1; }
[[ -r "$RPM" ]] || { echo "RPM not readable: ${RPM}" >&2; exit 1; }

NAME=$(basename "$RPM")
DIGEST="sha256:$(sha256sum "$RPM" | cut -d' ' -f1)"
bytes=$(stat -c%s "$RPM")
NL=$'\n'
dbg "rpm=${RPM} bytes=${bytes} digest=${DIGEST} release_dir=${RELEASE_DIR} sites=${#SITES[@]}"

hmac_sha1() { printf '%s' "$2" | openssl dgst -sha1 -hmac "$1" | awk '{print $NF}'; }

# sign METHOD SECRET_ID SECRET_KEY SIGNED_HEADERS HEADER_LIST, for object $KEY.
# SIGNED_HEADERS is "k=v&k=v" with lowercase keys sorted and URL-encoded values.
sign() {
  local now keytime http_string string_to_sign
  now=$(date +%s)
  keytime="${now};$((now + 3600))"
  http_string="$1${NL}${KEY}${NL}${NL}$4${NL}"
  string_to_sign="sha1${NL}${keytime}${NL}$(printf '%s' "$http_string" | openssl dgst -sha1 | awk '{print $NF}')${NL}"
  printf 'q-sign-algorithm=sha1&q-ak=%s&q-sign-time=%s&q-key-time=%s&q-header-list=%s&q-url-param-list=&q-signature=%s' \
    "$2" "$keytime" "$keytime" "$5" "$(hmac_sha1 "$(hmac_sha1 "$3" "$keytime")" "$string_to_sign")"
}

body=$(mktemp)
curl_err=$(mktemp)
trap 'rm -f "$body" "$curl_err"' EXIT

for site in "${SITES[@]}"; do
  read -r bucket endpoint root sid skey <<<"$site"
  if [[ -z "${bucket}" || -z "${endpoint}" || -z "${root}" || -z "${sid}" || -z "${skey}" ]]; then
    echo "bad site entry (need bucket endpoint root secret_id secret_key): ${site%% *}" >&2
    exit 1
  fi
  host="${bucket}.${endpoint}"
  KEY="/${root}/${RELEASE_DIR}/${NAME}"
  dbg "PUT https://${host}${KEY}"
  t=$SECONDS
  auth=$(sign put "$sid" "$skey" "host=${host}&x-cos-meta-sha256=${DIGEST/:/%3A}" "host;x-cos-meta-sha256")
  rc=0
  code=$(curl -sS --retry 3 -o "$body" -w '%{http_code}' -X PUT -T "$RPM" \
    -H "Authorization: ${auth}" -H "x-cos-meta-sha256: ${DIGEST}" \
    "https://${host}${KEY}" 2>"$curl_err") || rc=$?
  dbg "PUT ${bucket} HTTP ${code:-<none>} curl_exit=${rc} elapsed=$((SECONDS - t))s"
  if [[ $rc -ne 0 || "$code" != 200 ]]; then
    echo "upload to ${bucket} failed: key=${KEY} curl_exit=${rc} HTTP ${code:-<none>} rpm=${RPM}" >&2
    [[ -s "$curl_err" ]] && cat "$curl_err" >&2
    [[ -s "$body" ]] && cat "$body" >&2
    exit 1
  fi
  # Read back the digest the agent will verify against.
  dbg "GET https://${host}${KEY} range=0-0"
  t=$SECONDS
  auth=$(sign get "$sid" "$skey" "host=${host}" "host")
  rc=0
  hdr=$(curl -sS --retry 3 -r 0-0 -o /dev/null -D - -H "Authorization: ${auth}" \
    "https://${host}${KEY}" 2>"$curl_err") || rc=$?
  dbg "GET ${bucket} curl_exit=${rc} elapsed=$((SECONDS - t))s"
  if [[ $rc -ne 0 ]]; then
    echo "verify on ${bucket} failed: key=${KEY} curl_exit=${rc}" >&2
    [[ -s "$curl_err" ]] && cat "$curl_err" >&2
    exit 1
  fi
  got=$(printf '%s\n' "$hdr" | tr -d '\r' | awk -F': ' 'tolower($1) == "x-cos-meta-sha256" {print $2}')
  dbg "GET ${bucket} x-cos-meta-sha256=${got:-<missing>} want=${DIGEST}"
  if [[ "$got" != "$DIGEST" ]]; then
    echo "verify on ${bucket} failed: key=${KEY} x-cos-meta-sha256=${got:-<missing>} want=${DIGEST}" >&2
    printf '%s\n' "$hdr" | tr -d '\r' | awk 'tolower($0) ~ /^(http\/|x-cos-|content-length:|etag:)/' >&2
    exit 1
  fi
  echo "uploaded ${KEY} to ${bucket}"
done
