#!/bin/sh
# SPDX-FileCopyrightText: 2026 Thales Group and the k8s-kms-plugin Contributors
# SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
# SPDX-License-Identifier: MIT
#
# Fails when a copyright notice drifts, or when a file that can carry one does not
# carry the Eclipse KeySealer holder.
#
# k8s-kms-plugin has two eras — work Thales Group wrote before contributing the
# project to the Eclipse Foundation, and work since — so the holder set is closed
# rather than singular. A notice that is not one of the forms below is drift even
# when it names the same people: "©" against "(c)", a re-added "Copyright" prefix,
# "maintainers" or "authors" against "Contributors", a renamed umbrella. The exact
# phrasing is what a downstream summary quotes
# (https://www.eclipse.org/projects/handbook/#ip-copyright-headers), and the tag
# form is the one the REUSE FAQ recommends
# (https://reuse.software/faq/#standard-copyright).
#
# Checked:
#
#   1. every SPDX-FileCopyrightText tag names one of the known holders;
#   2. every tracked file that can carry a notice carries the Eclipse KeySealer one,
#      so new work is tied to the Foundation even where a file also credits Thales
#      Group.
#
# Not checked: the prose "Copyright (c) …" form, which `make reuse` already pins to
# `LICENSES/` with `cmp`, and licence texts, which stay verbatim.
#
# Requirements: git. No token, no network.

set -eu

cd "$(dirname "$0")/.."

holder='2026 Contributors to the Eclipse KeySealer project'

# Files that cannot carry the holder inline. Keep this list short and justified: an
# entry here means the file's own tooling cannot be annotated, and REUSE.toml
# declares it instead — the two lists must agree.
exempt='.go-version
go.sum
website/go.sum
go-licenses.tpl
LICENSE
LICENSES/MIT.txt'

# Directories declared wholesale in REUSE.toml, or generated into it.
exempt_dirs='website/
docs/images/
docs/puml-diagrams/
docs/cli-user-interface/markdown/
docs/cli-user-interface/txt/'

allowed=$(mktemp)
trap 'rm -f "$allowed"' EXIT

cat >"$allowed" <<'EOF'
2026 Contributors to the Eclipse KeySealer project
2026 Thales Group and the k8s-kms-plugin Contributors
EOF

status=0

# 1. The closed set of notices. REUSE.toml is the declaration table, not a notice:
# its entries repeat the same holders in TOML syntax.
drifting=$(git grep -n -E '^[[:blank:]]*[#*/;-]*[[:blank:]]*SPDX-FileCopyrightText:' -- . ':!REUSE.toml' 2>/dev/null |
    awk -v list="$allowed" '
        BEGIN { while ((getline line < list) > 0) ok[line] = 1 }
        {
            notice = $0
            sub(/^[^:]+:[0-9]+:/, "", notice)
            sub(/^[[:blank:]]*[#*\/;-]*[[:blank:]]*/, "", notice)
            sub(/^SPDX-FileCopyrightText:[[:blank:]]*/, "", notice)
            if (!(notice in ok)) print $0
        }' || true)

if [ -n "$drifting" ]; then
    echo "copyright notice(s) outside the holders k8s-kms-plugin uses:"
    printf '%s\n' "$drifting" | sed 's/^/  /'
    echo
    echo "known holders:"
    sed 's/^/  /' "$allowed"
    status=1
fi

# 2. The KeySealer holder, present everywhere a notice fits.
is_exempt() {
    if printf '%s\n' "$exempt" | grep -qxF "$1"; then
        return 0
    fi
    for dir in $exempt_dirs; do
        case "$1" in "$dir"*) return 0 ;; esac
    done
    return 1
}

missing=$(git ls-files | while read -r file; do
    is_exempt "$file" && continue
    grep -qF "$holder" "$file" 2>/dev/null || echo "$file"
done)

if [ -n "$missing" ]; then
    echo "file(s) with no Eclipse KeySealer copyright notice:"
    printf '%s\n' "$missing" | sed 's/^/  /'
    echo
    echo "add the tag inline, or declare the file in REUSE.toml when it cannot carry one"
    status=1
fi

if [ "$status" -eq 0 ]; then
    echo "copyright notices name the known holders, and every file carries the Eclipse KeySealer one"
fi

exit "$status"
