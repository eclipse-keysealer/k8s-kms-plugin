---
title: "CLI flags, environment variables and config keys"
description: "Every k8s-kms-plugin flag with its environment variable, config file key, type and default value."
weight: 5
generator: "k8s-kms-plugin docs -f markdown"
---
<!--
SPDX-FileCopyrightText: 2026 Thales Group and the k8s-kms-plugin Contributors
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
SPDX-License-Identifier: MIT
-->

| Command | Flags (long) | Flags (short) | Env Var | Config File Keys | Default Value | Type | Persistent Flag | Usage |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| k8s-kms-plugin | --help | -h | K8S_KMS_PLUGIN_HELP | k8s-kms-plugin.help | false | bool | false | help for k8s-kms-plugin |
| k8s-kms-plugin | --config |  | K8S_KMS_PLUGIN_CONFIG | k8s-kms-plugin.config |  | string | true | Path to a YAML, TOML or JSON configuration file. Without it, k8s-kms-plugin.conf.{yaml,yml,json,toml} is looked up in $HOME and $HOME/.config/k8s-kms-plugin/; /etc is never searched. |
| k8s-kms-plugin | --debug |  | K8S_KMS_PLUGIN_DEBUG | k8s-kms-plugin.debug | false | bool | true | Shorthand for --log-level=debug. Mutually exclusive with --log-level. |
| k8s-kms-plugin | --log-format |  | K8S_KMS_PLUGIN_LOG_FORMAT | k8s-kms-plugin.log-format | text | string | true | Log output format. One of: text (coloured, for a terminal), json (for a log collector). Logs always go to stderr. |
| k8s-kms-plugin | --log-level |  | K8S_KMS_PLUGIN_LOG_LEVEL | k8s-kms-plugin.log-level | info | string | true | Verbosity. One of: trace, debug, info, warn, error, quiet. "quiet" silences logging entirely. Mutually exclusive with --debug. |
| k8s-kms-plugin completion | --help | -h | K8S_KMS_PLUGIN_COMPLETION_HELP | k8s-kms-plugin.completion.help | false | bool | false | help for completion |
| k8s-kms-plugin completion bash | --help | -h | K8S_KMS_PLUGIN_COMPLETION_BASH_HELP | k8s-kms-plugin.completion.bash.help | false | bool | false | help for bash |
| k8s-kms-plugin completion fish | --help | -h | K8S_KMS_PLUGIN_COMPLETION_FISH_HELP | k8s-kms-plugin.completion.fish.help | false | bool | false | help for fish |
| k8s-kms-plugin completion powershell | --help | -h | K8S_KMS_PLUGIN_COMPLETION_POWERSHELL_HELP | k8s-kms-plugin.completion.powershell.help | false | bool | false | help for powershell |
| k8s-kms-plugin completion zsh | --help | -h | K8S_KMS_PLUGIN_COMPLETION_ZSH_HELP | k8s-kms-plugin.completion.zsh.help | false | bool | false | help for zsh |
| k8s-kms-plugin docs | --format | -f | K8S_KMS_PLUGIN_DOCS_FORMAT | k8s-kms-plugin.docs.format | markdown | string | false | Output format. One of: markdown (what the documentation site publishes), man, rst, yaml, cli-table-csv, cli-table-pretty, cli-table-html, all. |
| k8s-kms-plugin docs | --help | -h | K8S_KMS_PLUGIN_DOCS_HELP | k8s-kms-plugin.docs.help | false | bool | false | help for docs |
| k8s-kms-plugin docs | --output-dir | -o | K8S_KMS_PLUGIN_DOCS_OUTPUT_DIR | k8s-kms-plugin.docs.output-dir | $TMPDIR/k8s-kms-plugin-docs-<timestamp> | string | false | Directory the generated files are written to. Defaults to a fresh timestamped directory under $TMPDIR, so two ad hoc runs never overwrite each other. |
| k8s-kms-plugin docs | --provenance |  | K8S_KMS_PLUGIN_DOCS_PROVENANCE | k8s-kms-plugin.docs.provenance | auto | bool | false | Stamp the build and CI run that produced the pages into the front matter of the generated markdown. Defaults to true when GITHUB_ACTIONS=true, so the published site records its build while the committed tree stays free of volatile data. |
| k8s-kms-plugin serve | --help | -h | K8S_KMS_PLUGIN_SERVE_HELP | k8s-kms-plugin.serve.help | false | bool | false | help for serve |
| k8s-kms-plugin serve | --algorithm-family |  | K8S_KMS_PLUGIN_SERVE_ALGORITHM_FAMILY | k8s-kms-plugin.serve.algorithm-family | aes-gcm | algorithmFamily | true | Mechanism the KEK is used with. One of: aes-gcm, aes-cbc, rsa-oaep (deprecated, not post-quantum safe), ml-kem. Key size and ML-KEM parameter set are read from the key on the token, not configured here. |
| k8s-kms-plugin serve | --p11-hmac-id |  | K8S_KMS_PLUGIN_SERVE_P11_HMAC_ID | k8s-kms-plugin.serve.p11-hmac-id |  | string | true | CKA_ID of the HMAC key authenticating the ciphertext, hex. aes-cbc only. Mutually exclusive with --p11-hmac-label. |
| k8s-kms-plugin serve | --p11-hmac-label |  | K8S_KMS_PLUGIN_SERVE_P11_HMAC_LABEL | k8s-kms-plugin.serve.p11-hmac-label |  | string | true | CKA_LABEL of the HMAC key authenticating the ciphertext. aes-cbc only. Mutually exclusive with --p11-hmac-id. The key must also carry a CKA_ID on the token. |
| k8s-kms-plugin serve | --p11-key-id |  | K8S_KMS_PLUGIN_SERVE_P11_KEY_ID | k8s-kms-plugin.serve.p11-key-id |  | string | true | CKA_ID of the KEK, hex. Mutually exclusive with --p11-key-label, one of the two required. This is the ID Kubernetes stores in etcd alongside the data. |
| k8s-kms-plugin serve | --p11-key-label |  | K8S_KMS_PLUGIN_SERVE_P11_KEY_LABEL | k8s-kms-plugin.serve.p11-key-label |  | string | true | CKA_LABEL of the KEK. Mutually exclusive with --p11-key-id, one of the two required. The key must also carry a CKA_ID on the token: that is what is stored in etcd. |
| k8s-kms-plugin serve | --p11-label |  | K8S_KMS_PLUGIN_SERVE_P11_LABEL | k8s-kms-plugin.serve.p11-label |  | string | true | Token label (CKA_LABEL of the token, not of the key) identifying which token to open. Takes precedence over --p11-slot. |
| k8s-kms-plugin serve | --p11-lib |  | K8S_KMS_PLUGIN_SERVE_P11_LIB | k8s-kms-plugin.serve.p11-lib |  | string | true | Path to the PKCS #11 library of the TPM or HSM, e.g. /usr/lib/softhsm/libsofthsm2.so. |
| k8s-kms-plugin serve | --p11-pin |  | K8S_KMS_PLUGIN_SERVE_P11_PIN | k8s-kms-plugin.serve.p11-pin |  | string | true | PIN of the token. Omit it to be prompted with hidden input; pass an empty string for a token that takes no PIN. Prefer the environment variable: process arguments are world-readable. |
| k8s-kms-plugin serve | --p11-slot |  | K8S_KMS_PLUGIN_SERVE_P11_SLOT | k8s-kms-plugin.serve.p11-slot | 0 | int | true | Slot number to open. Only used when --p11-label is empty. |
| k8s-kms-plugin serve | --provider |  | K8S_KMS_PLUGIN_SERVE_PROVIDER | k8s-kms-plugin.serve.provider | p11 | string | true | PKCS #11 driver quirks to apply. One of: p11 (generic), softhsm, luna, dpod. luna and dpod take the GCM IV from the HSM. |
| k8s-kms-plugin serve | --socket |  | K8S_KMS_PLUGIN_SERVE_SOCKET | k8s-kms-plugin.serve.socket | /tmp/run/hsm-plugin-server.sock | string | true | Unix socket the gRPC server listens on, e.g. /run/user/$(id -u)/k8s-kms-plugin.sock. Created with mode 0775 so a client under a shared gid can connect. |
| k8s-kms-plugin serve rotation | --help | -h | K8S_KMS_PLUGIN_SERVE_ROTATION_HELP | k8s-kms-plugin.serve.rotation.help | false | bool | false | help for rotation |
| k8s-kms-plugin serve rotation | --old-algorithm-family |  | K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_ALGORITHM_FAMILY | k8s-kms-plugin.serve.rotation.old-algorithm-family | aes-gcm | algorithmFamily | false | Mechanism the old KEK was used with. One of: aes-gcm, aes-cbc, rsa-oaep (deprecated, not post-quantum safe), ml-kem. Required: data written under it cannot be read back with the wrong mechanism. |
| k8s-kms-plugin serve rotation | --old-p11-hmac-id |  | K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_P11_HMAC_ID | k8s-kms-plugin.serve.rotation.old-p11-hmac-id |  | string | false | CKA_ID of the old HMAC key, as a hex string. aes-cbc only. Mutually exclusive with --old-p11-hmac-label. |
| k8s-kms-plugin serve rotation | --old-p11-hmac-label |  | K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_P11_HMAC_LABEL | k8s-kms-plugin.serve.rotation.old-p11-hmac-label |  | string | false | CKA_LABEL of the old HMAC key. aes-cbc only. Mutually exclusive with --old-p11-hmac-id. |
| k8s-kms-plugin serve rotation | --old-p11-key-id |  | K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_P11_KEY_ID | k8s-kms-plugin.serve.rotation.old-p11-key-id |  | string | false | CKA_ID of the old KEK, as a hex string. Mutually exclusive with --old-p11-key-label; exactly one of the two is required. |
| k8s-kms-plugin serve rotation | --old-p11-key-label |  | K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_P11_KEY_LABEL | k8s-kms-plugin.serve.rotation.old-p11-key-label |  | string | false | CKA_LABEL of the old KEK. Mutually exclusive with --old-p11-key-id; exactly one of the two is required. The key must also carry a CKA_ID on the token. |
| k8s-kms-plugin serve rotation | --old-p11-label |  | K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_P11_LABEL | k8s-kms-plugin.serve.rotation.old-p11-label |  | string | false | Token label of the old KEK's token. Takes precedence over --old-p11-slot. |
| k8s-kms-plugin serve rotation | --old-p11-lib |  | K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_P11_LIB | k8s-kms-plugin.serve.rotation.old-p11-lib |  | string | false | Path to the PKCS #11 library of the old KEK's TPM or HSM. |
| k8s-kms-plugin serve rotation | --old-p11-pin |  | K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_P11_PIN | k8s-kms-plugin.serve.rotation.old-p11-pin |  | string | false | PIN of the old KEK's token. If omitted, prompted interactively with hidden input; pass an empty string explicitly for a token that takes no PIN. |
| k8s-kms-plugin serve rotation | --old-p11-slot |  | K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_P11_SLOT | k8s-kms-plugin.serve.rotation.old-p11-slot | 0 | int | false | Slot number of the old KEK's token. Only used when --old-p11-label is empty. |
| k8s-kms-plugin serve rotation | --old-provider |  | K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_PROVIDER | k8s-kms-plugin.serve.rotation.old-provider | p11 | string | false | PKCS #11 driver quirks to apply to the old KEK's token. One of: p11, softhsm, luna, dpod. |
| k8s-kms-plugin version | --help | -h | K8S_KMS_PLUGIN_VERSION_HELP | k8s-kms-plugin.version.help | false | bool | false | help for version |
| k8s-kms-plugin version | --output | -o | K8S_KMS_PLUGIN_VERSION_OUTPUT | k8s-kms-plugin.version.output |  | string | false | Machine-readable output format. One of: yaml, json. Omit for a single human-readable line. |
| k8s-kms-plugin version | --pretty | -P | K8S_KMS_PLUGIN_VERSION_PRETTY | k8s-kms-plugin.version.pretty | true | bool | false | Indent the JSON output. Set to false for a one-line string. |
| Command | Flags (long) | Flags (short) | Env Var | Config File Keys | Default Value | Type | Persistent Flag | Usage |