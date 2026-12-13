#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <release-directory> <empty-staging-directory>" >&2
    exit 2
fi

release_dir=$(CDPATH='' cd -- "$1" && pwd)
staging_dir=$2

if [ -e "$staging_dir" ]; then
    if [ ! -d "$staging_dir" ] || [ -n "$(find "$staging_dir" -mindepth 1 -print -quit)" ]; then
        echo "SBOM staging path must be an empty directory: $staging_dir" >&2
        exit 2
    fi
else
    mkdir -p -- "$staging_dir"
fi

archive_count=0
for arch in amd64 arm64; do
    set -- "$release_dir"/ssh3-uid-helper_*_linux_"$arch".tar.gz
    if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
        echo "expected exactly one $arch release archive" >&2
        exit 1
    fi
    archive=$1

    if tar -tzf "$archive" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
        echo "unsafe path in release archive: $archive" >&2
        exit 1
    fi
    tar --extract --gzip --file "$archive" --directory "$staging_dir" \
        --no-same-owner --no-same-permissions
    archive_count=$((archive_count + 1))
done

[ "$archive_count" -eq 2 ]
[ "$(find "$staging_dir" -type f -name cmxsafe-ssh3-helper | wc -l)" -eq 2 ]
[ "$(find "$staging_dir" -type f -name cmxsafe-endpointd | wc -l)" -eq 2 ]

echo "staged $archive_count unpacked release archives for SBOM generation"
