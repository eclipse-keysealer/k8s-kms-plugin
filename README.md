<!--
SPDX-FileCopyrightText: 2026 Thales Group and the k8s-kms-plugin Contributors
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
SPDX-License-Identifier: MIT
-->

# `k8s-kms-plugin` 🔐

<!-- Badges: every one is drawn by shields.io with style=flat-square, so they share a height, a
     typeface and a corner radius. GitHub's own actions/workflows/*/badge.svg, pkg.go.dev's badge and
     api.scorecard.dev's badge each render at their own metrics and take no style parameter, which is
     why the shields.io equivalents are used instead. The two rows are deliberate: what the project
     is, then whether it is healthy.

     The documentation badge and the Docs workflow badge below point at this repository's own Pages
     site, which the Docs workflow publishes from the default branch. Both stay dark until that
     workflow has run here at least once and Pages is enabled. Every URL in this file is an absolute
     eclipse-keysealer one on purpose, so a fork's README keeps pointing at upstream.

     Security scanning is split across dedicated workflows, matching pkcs11-go and crypto11:
     govulncheck.yml (Vulnerability scan), gosec.yml (Security scan), codeql.yml (CodeQL) and
     trivy.yml (container & filesystem CVEs, no badge). -->
[![Documentation](https://img.shields.io/badge/documentation-online-1f6feb?style=flat-square&logo=hugo&logoColor=white)](https://eclipse-keysealer.github.io/k8s-kms-plugin/)
[![Licence](https://img.shields.io/github/license/eclipse-keysealer/k8s-kms-plugin?style=flat-square&logo=opensourceinitiative&logoColor=white&color=1f6feb)](./LICENSE)
[![Go Reference](https://img.shields.io/badge/pkg.go.dev-reference-007d9c?style=flat-square&logo=go&logoColor=white)](https://pkg.go.dev/github.com/eclipse-keysealer/k8s-kms-plugin)
[![Release](https://img.shields.io/github/v/release/eclipse-keysealer/k8s-kms-plugin?style=flat-square&logo=github&logoColor=white&color=1f6feb)](https://github.com/eclipse-keysealer/k8s-kms-plugin/releases/latest)
[![Changelog](https://img.shields.io/badge/changelog-v1.0.0-1f6feb?style=flat-square&logo=keepachangelog&logoColor=white)](./CHANGELOG.md)

[![Build](https://img.shields.io/github/actions/workflow/status/eclipse-keysealer/k8s-kms-plugin/ci.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=build)](https://github.com/eclipse-keysealer/k8s-kms-plugin/actions/workflows/ci.yml)
[![Lint](https://img.shields.io/github/actions/workflow/status/eclipse-keysealer/k8s-kms-plugin/lint.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=lint)](https://github.com/eclipse-keysealer/k8s-kms-plugin/actions/workflows/lint.yml)
[![Vulnerability scan](https://img.shields.io/github/actions/workflow/status/eclipse-keysealer/k8s-kms-plugin/govulncheck.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=vulnerability%20scan)](https://github.com/eclipse-keysealer/k8s-kms-plugin/actions/workflows/govulncheck.yml)
[![Security scan](https://img.shields.io/github/actions/workflow/status/eclipse-keysealer/k8s-kms-plugin/gosec.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=security%20scan)](https://github.com/eclipse-keysealer/k8s-kms-plugin/actions/workflows/gosec.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/eclipse-keysealer/k8s-kms-plugin/codeql.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=codeql)](https://github.com/eclipse-keysealer/k8s-kms-plugin/actions/workflows/codeql.yml)
[![Release build](https://img.shields.io/github/actions/workflow/status/eclipse-keysealer/k8s-kms-plugin/release.yml?style=flat-square&logo=githubactions&logoColor=white&label=release%20build)](https://github.com/eclipse-keysealer/k8s-kms-plugin/actions/workflows/release.yml)
[![Docs site](https://img.shields.io/github/actions/workflow/status/eclipse-keysealer/k8s-kms-plugin/docs.yml?branch=master&style=flat-square&logo=githubactions&logoColor=white&label=docs)](https://github.com/eclipse-keysealer/k8s-kms-plugin/actions/workflows/docs.yml)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/eclipse-keysealer/k8s-kms-plugin?style=flat-square&logo=openssf&logoColor=white&label=openssf%20scorecard)](https://scorecard.dev/viewer/?uri=github.com/eclipse-keysealer/k8s-kms-plugin)

`k8s-kms-plugin serve` implements the [Kubernetes KMS v2 API](https://pkg.go.dev/k8s.io/kms/apis/v2) protocol as a gRPC service that leverages a remote or local HSM via PKCS11.
`k8s-kms-plugin serve rotation` supports key rotation operations.

<!-- The same diagram is on the documentation site's home page (website/content/_index.md); change
     both together. It sets no Mermaid theme on purpose, so GitHub and the site can each draw it in
     light or dark mode; the plugin's blue fill and white text were chosen to read on both. -->
```mermaid
%%{init: {"flowchart": {"nodeSpacing": 16, "rankSpacing": 32, "padding": 8}}}%%
flowchart TB
    K8S["kube-apiserver"]
    PLG(["k8s-kms-plugin"])
    DRV["vendor PKCS #11 driver"]
    HSM{{"TPM / HSM · KEK"}}
    K8S <-->|"KMS v2 API<br/>gRPC over a plaintext<br/>unix socket"| PLG
    PLG <-->|"PKCS #11 C API<br/>up to v3.2"| DRV
    DRV <-->|"USB · network · TPM"| HSM
    classDef main fill:#1f6feb,stroke:#1f6feb,color:#fff,font-weight:bold,font-size:18px
    class PLG main
```

Supported `--algorithm-family` values (key size / parameter set is derived at runtime from the HSM key):

- `aes-gcm` — AES-GCM symmetric encryption (128 / 192 / 256-bit)
- `aes-cbc` — AES-CBC symmetric encryption with HMAC-SHA256 authentication
- `rsa-oaep` — RSA-OAEP asymmetric encryption — **deprecated for new keys**, not post-quantum safe;
  prefer `ml-kem` or `aes-gcm`. Selecting it logs a warning at startup.
- `ml-kem` — post-quantum ML-KEM hybrid encryption (CRYSTALS-Kyber / FIPS 203; ML-KEM-512, ML-KEM-768, ML-KEM-1024)

For what each family actually does to the data — keys used, primitives composed, wire format, and which
operations run inside the HSM — see [Cryptographic Schemes](./docs/cryptographic-schemes.md).

This plugin will also run in proxy mode which can connect to a remote plugin service running in a secure network device (Key Managers)

> [!IMPORTANT]
> **Droping support of KMS v1**: Newer (after 2025) version of the `k8s-kms-plugin` droped support for [Kubernetes KMSv1](https://pkg.go.dev/k8s.io/kms/apis/v1beta1),
> as KMSv1 is deprecated in Kubernetes v1.28 and disabled by default since Kubernetes v1.29.

> [!NOTE]
> This documentation is under construction and needs to be updated to remove/archive references to KMS v1 and
> document KMS v2 operations.

# Part of Eclipse KeySealer

`k8s-kms-plugin` is part of [Eclipse KeySealer](https://projects.eclipse.org/projects/technology.keysealer),
which brings HSM-backed key management to Kubernetes. It relies on [crypto11](https://github.com/eclipse-keypont/crypto11), [gose](https://github.com/eclipse-keypont/gose)
and [pkcs11-go](https://github.com/eclipse-keypont/pkcs11-go) from the related
[Eclipse KeyPont](https://projects.eclipse.org/projects/technology.keypont) project for its PKCS#11 bindings. _"Pont"_ is french for "bridge"

## How k8s-kms-plugin fits in

```mermaid
%%{init: {"flowchart": {"nodeSpacing": 16, "rankSpacing": 32, "padding": 8}}}%%
flowchart TB
    PLG(["k8s-kms-plugin<br/>KMS v2 gRPC service"])
    GOSE(["gose<br/>JOSE · JWT · JWK · JWS · JWKS"])
    C11(["crypto11<br/>crypto.Signer / crypto.Decrypter"])
    P11(["pkcs11-go<br/>cryptoki + p11"])
    DRV["vendor PKCS #11 driver"]
    HSM{{"TPM / HSM · KEK"}}

    PLG --> GOSE
    PLG --> C11
    GOSE --> C11
    C11 --> P11
    P11 <-->|"PKCS #11 C API<br/>up to v3.2"| DRV
    DRV <-->|"USB · network · TPM"| HSM

    classDef main fill:#1f6feb,stroke:#1f6feb,color:#fff,font-weight:bold,font-size:16px
    class PLG main
```

# 🚤 Quick Start 🚀

**TL;DR**: For a quick start experience, try the `k8s-kms-plugin` with a software (virtual) HSM, then plug it into a
throwaway Kubernetes cluster:

1. [SoftHSMv3 (`pqctoday-hsm`) & `k8s-kms-plugin`](./docs/hsm-guides/softhsm-v3.md) — **recommended** HSM: supports all algorithm families including ML-KEM
2. [`KinD` & `k8s-kms-plugin`](./docs/kubernetes-guides/kind-kubernetes.md) — **recommended** cluster: single-node Kubernetes on Podman or Docker, deleted in one command

The [Quick start](./docs/quick-start.md) page has the same two steps and where to go once they work. To
*understand* the plugin before trying it, get started with [Concepts & Architecture](./docs/overview.md) instead.

Other HSMs and TPMs (Thales eToken Fusion, YubiHSM 2, SoftHSMv2, TPM emulator), and the other
Kubernetes distribution guide (`k3s`), are listed in the [documentation index](./docs/README.md).

# Documentation 📚

📖 **Browse it online: [eclipse-keysealer.github.io/k8s-kms-plugin](https://eclipse-keysealer.github.io/k8s-kms-plugin/)**
— searchable, with a sidebar and a [glossary](https://eclipse-keysealer.github.io/k8s-kms-plugin/docs/glossary/).

The same pages live in [`docs/`](./docs/README.md) and render here on GitHub, so either surface works.
A fork publishes its own copy at `https://<owner>.github.io/<repository>/` once its Docs workflow has
run. Start here:

| Guide | What it covers |
|-------|----------------|
| [Concepts & Architecture](./docs/overview.md) | Terminology, where the plugin sits in the KMS v2 envelope scheme, deployment topologies (single node and HA), key rotation |
| [Cryptographic Schemes](./docs/cryptographic-schemes.md) | What each `--algorithm-family` does to the data: keys, primitives, wire format, and which operations stay inside the HSM |
| [Installation](./docs/installation.md) | Getting a release binary or package, verifying its signature and provenance, `go install`, building from source, container images |
| [HSM & TPM guides](./docs/hsm-guides/README.md) | One page per PKCS #11 provider — software and hardware — plus the matrix of which algorithm families and key sizes were tested on each |
| [Kubernetes integration guides](./docs/kubernetes-guides/README.md) | Making a cluster's `kube-apiserver` encrypt Secrets through the plugin: `KinD` and `k3s` |
| [CLI reference](./docs/cli-user-interface/README.md) | Help output, shell completion, configuration precedence, and the generated [per-command reference](./docs/cli-user-interface/markdown/README.md) and [flag / environment variable / config key table](./docs/cli-user-interface/markdown/cli-env-var-table.md) |
| [Helper tools & scripts](./docs/tools-and-scripts/README.md) | `create-dev-token` for a ready-made SoftHSM token, `grpcurl` scripts to drive the API without a cluster, and the `KinD` staging script |
| [Development & Debugging](./docs/development.md) | Repository layout, running the three test suites, building against `crypto11`/`gose` branches, `delve` and `vscode` debugging |
| [Supply Chain Security](./docs/supply-chain-security.md) | Vulnerability scanning, release signing, and verifying artifacts, container images and SLSA provenance |

Release notes and the KMS v1 → v2 migration record are in [`CHANGELOG.md`](./CHANGELOG.md).

# Contributing

Contributions are welcome. Before opening a pull request, please run:

```sh
make lint            # golangci-lint
make test            # unit tests, race detector enabled
make check-doc-links # relative links and #anchors in the documentation
```

If you changed a CLI flag or command, regenerate the CLI reference with `make doc`; if you changed
dependencies, refresh [`NOTICE.md`](./NOTICE.md) with `make notices`. Both write tracked files.

See [Development & Debugging](./docs/development.md) for the full development setup, and
[`CONTRIBUTORS`](./CONTRIBUTORS) for the list of contributors.

# Licence

[MIT](./LICENSE) — see [`NOTICE.md`](./NOTICE.md) for third-party dependency licences.

Every file declares its copyright holder and licence with `SPDX-FileCopyrightText` and
`SPDX-License-Identifier` tags under the [REUSE specification](https://reuse.software) v3.3. `make
reuse` lints that locally; the REUSE workflow runs it, and the `NOTICE.md` drift check (`make
check-notices`), on every push. The files that cannot carry a comment — `go.sum`, `.go-version`, the
diagram exports, the Hugo site — are declared in [`REUSE.toml`](./REUSE.toml).

A file carries two holder lines where both apply, because the plugin spans two eras: work Thales Group
wrote before the project moved to the Eclipse Foundation, and work since. Both are real. `Copyright
(c) …` appears only in `LICENSE` and `LICENSES/MIT.txt`, where the MIT text needs it; the tags carry
the holder alone, as the [REUSE FAQ](https://reuse.software/faq/#standard-copyright) recommends.
