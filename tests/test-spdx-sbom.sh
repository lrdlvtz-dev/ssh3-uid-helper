#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <spdx-json>" >&2
    exit 2
fi

sbom=$1

jq -e '
  def named_files($name):
    [.files[] |
      select(.fileName == $name or (.fileName | endswith("/" + $name)))];
  def has_sha256:
    any(.checksums[]?;
      .algorithm == "SHA256" and
      (.checksumValue | type == "string" and length == 64));

  (.spdxVersion | type == "string" and startswith("SPDX-")) and
  (.packages | type == "array" and length > 0) and
  (.files | type == "array" and length > 0) and
  (named_files("cmxsafe-ssh3-helper") | length == 2) and
  (named_files("cmxsafe-endpointd") | length == 2) and
  (named_files("cmxsafe-ssh3-helper") | all(.[]; has_sha256)) and
  (named_files("cmxsafe-endpointd") | all(.[]; has_sha256))
' "$sbom" >/dev/null

echo 'SPDX SBOM package and file metadata checks passed'
