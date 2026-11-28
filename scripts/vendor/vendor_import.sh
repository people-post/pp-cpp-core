#!/usr/bin/env bash
# Populate third_party/ from upstream git tags: curl (zlib and googletest: libp2p_vendor_import.sh). Safe to re-run
# when bumping versions.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
THIRD_PARTY="${ROOT}/third_party"
TMP="${ROOT}/.vendor_import_tmp"

declare -A REPOS=(
  [curl]="https://github.com/curl/curl.git|curl-8_11_1"
)

DEFAULT_ORDER=(curl)

preserve_pp_cmake() {
  local name="$1"
  local dest="${THIRD_PARTY}/${name}"
  local backup="${TMP}/${name}_CMakeLists.txt"
  if [[ -f "${dest}/CMakeLists.txt" ]]; then
    cp "${dest}/CMakeLists.txt" "${backup}"
  else
    rm -f "${backup}"
  fi
}

restore_pp_cmake() {
  local name="$1"
  local dest="${THIRD_PARTY}/${name}"
  local backup="${TMP}/${name}_CMakeLists.txt"
  if [[ -f "${backup}" ]]; then
    cp "${backup}" "${dest}/CMakeLists.txt"
  fi
}

mkdir -p "${THIRD_PARTY}"
rm -rf "${TMP}"
mkdir -p "${TMP}"

PATCH_JSON="${TMP}/upstream_patch.json"
echo "{}" > "${PATCH_JSON}"

if [[ $# -gt 0 ]]; then
  ORDER=("$@")
else
  ORDER=("${DEFAULT_ORDER[@]}")
fi

for name in "${ORDER[@]}"; do
  if [[ -z "${REPOS[$name]+x}" ]]; then
    echo "error: unknown vendored dependency '${name}'" >&2
    exit 1
  fi

  IFS='|' read -r url tag <<< "${REPOS[$name]}"

  dest="${THIRD_PARTY}/${name}"
  clone_dir="${TMP}/${name}"

  echo "==> ${name} @ ${tag}"
  preserve_pp_cmake "${name}"

  git clone --depth 1 --branch "${tag}" "${url}" "${clone_dir}"
  commit="$(git -C "${clone_dir}" rev-parse HEAD)"

  rm -rf "${dest}"
  mkdir -p "${dest}"
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete --exclude='.git' "${clone_dir}/" "${dest}/"
  else
    cp -a "${clone_dir}/." "${dest}/"
    find "${dest}" -name '.git' -exec rm -rf {} + 2>/dev/null || true
  fi
  find "${dest}" -name '.git' -exec rm -rf {} + 2>/dev/null || true
  restore_pp_cmake "${name}"

  python3 - "${PATCH_JSON}" "${name}" "${url}" "${tag}" "${commit}" <<'PY'
import json, sys
from pathlib import Path
path, name, url, tag, commit = sys.argv[1:6]
data = json.loads(Path(path).read_text())
data[name] = {"repository": url, "tag": tag, "commit": commit}
Path(path).write_text(json.dumps(data))
PY

done

UPSTREAM="${THIRD_PARTY}/UPSTREAM.json"
python3 - "${UPSTREAM}" "${PATCH_JSON}" <<'PY'
import json
import sys
from pathlib import Path

upstream_path = Path(sys.argv[1])
patch_path = Path(sys.argv[2])

data = {}
if upstream_path.exists():
    data = json.loads(upstream_path.read_text())

patch = json.loads(patch_path.read_text())
# Merge each entry: the import refreshes where it came from and keeps the manifest's other fields (path, version,
# license, ...; third_party/README.md). Bump "version" by hand with the tag.
for name, entry in patch.items():
    data.setdefault(name, {}).update(entry)

upstream_path.write_text(json.dumps(data, indent=2) + "\n")
print(f"Updated {upstream_path}")
PY


rm -rf "${TMP}"

echo "Done. Review changes and commit third_party/."
