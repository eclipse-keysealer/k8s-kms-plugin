#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Thales Group and the k8s-kms-plugin Contributors
# SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
# SPDX-License-Identifier: MIT

# level 5 id debug
swtpm socket --server port="${SWTPMDATAPORT}" --ctrl type=tcp,port="${SWTPMCTRLPORT}" --tpm2 --tpmstate dir="${SWTPMSTATEDIR}" --flags not-need-init --pid file="${SWTPMPIDFILE}" --log file="${SWTPMLOGFILE}",level="${SWTPMLOGLEVEL}" > "${SWTPMRUNFILE}" 2>&1 &