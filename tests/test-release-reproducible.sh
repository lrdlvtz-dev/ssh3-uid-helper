#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <first-release-directory> <second-release-directory>" >&2
    exit 2
fi

first=$1
second=$2
[ -d "$first" ]
[ -d "$second" ]
[ -n "$(find "$first" -type f -print -quit)" ]
[ -n "$(find "$second" -type f -print -quit)" ]

diff --recursive --brief --no-dereference "$first" "$second"
echo 'release reproducibility checks passed'
