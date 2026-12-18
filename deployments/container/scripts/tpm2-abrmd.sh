#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Thales Group and the k8s-kms-plugin Contributors
# SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
# SPDX-License-Identifier: MIT

#tpm2-abrmd --tcti swtpm:port=3333 -l stdout > /run/vtpm2/tpm2-abrmd.log 2> /run/vtpm2/tpm2-abrmd.run &
tpm2-abrmd --tcti swtpm:port="${SWTPMDATAPORT}" --allow-root -l stdout 2> "${SWTPMABRMDRUNFILE}" &
printf "$!" > "${SWTPMABRMDPIDFILE}"
