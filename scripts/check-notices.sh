#!/bin/sh
# SPDX-FileCopyrightText: 2026 Thales Group and the k8s-kms-plugin Contributors
# SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
# SPDX-License-Identifier: MIT
#
# Fails if NOTICE.md no longer describes this module's dependency graph.
#
# Why this exists instead of regenerating into a scratch file: NOTICE.md is
# produced by `make notices`, which drives google/go-licenses, and that tool fails
# in its released form — v1.6.0, which `@latest` resolves to — when the package
# graph reaches the standard library packages the go1.27 toolchain added: `weak`
# carries no module information, which it treats as fatal (google/go-licenses#128):
#
#   Package weak does not have module info. Non go modules projects are no longer
#   supported.
#
# That is a tool defect, not a change in what k8s-kms-plugin depends on, so a check that
# needs the tool would be unrunnable on the toolchain this repository pins.
#
# What it checks instead needs nothing but the go command, and covers the drifts
# that actually happen:
#
#   1. a module an imported package comes from has no row in NOTICE.md — a new
#      dependency, or one promoted from test-only to runtime;
#   2. a row still points at a version the graph has moved past — the case a
#      `go get -u` produces, and the one that rotted twice before;
#   3. a row survives for a module nothing imports any more.
#
# It cannot check the licence column: that is a judgement about a licence text,
# and `make notices` is where it is made. Rows are keyed by package path (testify
# vendors difflib and spew, each with its own licence), so a row belongs to a
# module when it is that module's path or lies beneath it. A missing row for one
# of those sub-licensed packages is therefore invisible here; what is guaranteed
# is that every module is listed at the right version and nothing stale survives.
#
# Requirements: the go command and a resolved module graph. No token, and no
# network when the module cache is warm.

set -eu

cd "$(dirname "$0")/.."

NOTICE=${NOTICE:-NOTICE.md}

[ -f "$NOTICE" ] || { echo "$NOTICE is missing"; exit 1; }

graph=$(mktemp)
trap 'rm -f "$graph"' EXIT

# Modules that imported packages come from. `go list -deps` reports the module of
# every package it reaches, so a module named in go.mod that nothing imports is
# absent from both lists and, correctly, from NOTICE.md.
{
    go list -deps -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' ./...
    go list -deps -test -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' ./...
} 2>/dev/null | grep -v '^$' | sort -u |
    awk -v self="$(go list -m -f '{{.Path}}')" '$1 != self' >"$graph"

# First column of every table row, one per line. Extracted once: the tables are
# column-aligned by scripts/align-md-tables.awk, so a row is "| `path`<padding>|",
# never "| `path` |", and matching on the padded form would miss every row.
rows=$(mktemp)
trap 'rm -f "$graph" "$rows"' EXIT
sed -n 's/^| `\([^`]*\)`.*/\1/p' "$NOTICE" >"$rows"

has_row() {
    awk -v p="$1" '$0 == p || index($0, p "/") == 1 { found = 1 } END { exit !found }' "$rows"
}

in_graph() {
    while read -r path _; do
        case "$1" in
        "$path" | "$path"/*) return 0 ;;
        esac
    done <"$graph"
    return 1
}

status=0

# 1 and 2.
while read -r path version; do
    [ -n "$path" ] || continue
    if ! has_row "$path"; then
        echo "NOTICE.md has no row for $path $version: run 'make notices'"
        status=1
        continue
    fi
    # The version is checked against the whole row rather than a URL shape:
    # go-licenses writes https://.../blob/<version>/ for GitHub and
    # https://cs.opensource.google/go/x/<name>/+/<version>:LICENSE for the Go
    # project's modules. A row with no URL at all ("N/A") makes no version claim.
    if [ -n "$version" ] && grep -qF "| \`$path\`" "$NOTICE"; then
        row=$(grep -F "| \`$path\`" "$NOTICE" | head -n 1)
        case "$row" in
        *"$version"*) ;;
        *N/A*) ;;
        *)
            echo "NOTICE.md points $path at a version other than $version: run 'make notices'"
            status=1
            ;;
        esac
    fi
done <"$graph"

# 3.
if ! while read -r row; do
    in_graph "$row" || { echo "NOTICE.md still lists $row, which nothing imports: run 'make notices'"; exit 1; }
done <"$rows"; then
    status=1
fi

if [ "$status" -eq 0 ]; then
    echo "$NOTICE matches the dependency graph ($(wc -l <"$graph" | tr -d ' ') modules)"
fi
exit "$status"
