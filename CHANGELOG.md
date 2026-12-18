<!--
SPDX-FileCopyrightText: 2026 Thales Group and the k8s-kms-plugin Contributors
SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
SPDX-License-Identifier: MIT
-->

# Changelog

All notable changes to k8s-kms-plugin are documented in this file. For the full commit-level
history see [GitHub Releases](https://github.com/eclipse-keysealer/k8s-kms-plugin/releases).

## Unreleased

### Added

- **REUSE compliance.** Every file now declares its copyright holder and licence with
  `SPDX-FileCopyrightText`/`SPDX-License-Identifier` tags: 95 files gained a header, 149 that already
  named Thales Group gained the Eclipse KeySealer line beside it. The licence text is in
  `LICENSES/MIT.txt`, and the files that cannot carry a comment — `go.sum`, `.go-version`, the
  `docs/**` diagram exports, the Hugo site — are declared in `REUSE.toml`. `make reuse` lints it
  locally and a new REUSE workflow runs it on every push.
- `scripts/check-notices.sh` and `make check-notices`: `NOTICE.md` can no longer drift from the module
  graph. `make notices` still regenerates it, but the released `go-licenses` (v1.6.0, what `@latest`
  installs) fails when the package graph reaches the standard library's `weak` package
  (google/go-licenses#128), so the check uses only the go command and works on the toolchain this
  repository pins. It handles the column-aligned rows
  `scripts/align-md-tables.awk` produces and the two URL shapes go-licenses emits.

### Changed

- `LICENSE` gained a second holder line, `Copyright (c) 2026 Contributors to the Eclipse KeySealer
  project`. The plugin spans two eras — work Thales Group wrote before the project moved to the
  Eclipse Foundation, and work since — and both are real holders. `README.md` gained a Licence
  section stating that, and the two conventions the tags follow (eclipse-keypont/pkcs11-go#80).
- `NOTICE.md` was regenerated: it still pointed `crypto11` at `v2.0.0-rc10` while `go.mod` resolves
  `v2.0.0`.

### Security

Findings from an external security review of the plugin, triaged against the code rather than
taken at face value. Each was confirmed present before being fixed; the Istio-rooted findings in
the same review are not listed because the code they concern was already removed, and several
others were verified to be false positives and left alone.

- **The release pipeline installed syft and trivy by piping a script from a mutable branch into
  a root shell.** `setup-build-env` ran
  `curl -sSfL .../anchore/syft/main/install.sh | sudo sh` and the equivalent for trivy. Pinning
  the tool versions gave no protection, because the script executes before it reads the version
  argument. The step runs in the release job, which holds `contents: write`, `packages: write`,
  `id-token: write` and `attestations: write`, so anyone controlling either upstream `main`
  could have substituted every artefact the project ships and signed the result with its own
  cosign identity and SLSA provenance. Both are now installed through their official actions,
  pinned by commit SHA like every other action here, at the same tool versions as before.
- **A failed AES-CBC setup stranded an active PKCS#11 operation.** The `defer blockMode.Close()`
  that finalizes the operation was registered after the HMAC key lookup, while the CBC operation
  is opened before it, so an HMAC key that was missing or of the wrong type returned without
  finalizing. PKCS#11 permits one active operation per session, so the session was left
  poisoned and every subsequent encrypt and decrypt on it failed with `CKR_OPERATION_ACTIVE` —
  a configuration mistake turned into a plugin that stayed up and served nothing. Fixed on both
  the encrypt and the decrypt path.
- **ML-KEM leaked one HSM object per operation.** `Encapsulate` and `Decapsulate` create a
  shared-secret key object on the token and neither destroyed it. The objects are session
  objects, so they are reclaimed when the session closes — but the session lives as long as the
  process, so in practice one accumulated per `Encrypt` and per `Decrypt` until the token ran
  out of object slots. The Go-side copies were already wiped; this is the token-side
  counterpart.
- **The gRPC socket's permissions were applied after creation and ignored on failure.** The mode
  was set with `os.Chmod` after `net.Listen`, which resolves the path a second time: anything
  able to swap the socket for a symlink in between had `0775` applied to the symlink's target
  instead, and the default socket lives under `$TMPDIR`. A failed chmod was logged and then
  ignored, so the plugin went on to serve DEK unwrapping on a socket whose permissions nobody
  had chosen. The socket is now created under a umask, so `bind(2)` sets the final mode itself
  and the path is never resolved twice, and every failure is fatal. An **abstract socket**
  (`--socket @name`) is now rejected outright: it lives in the network namespace rather than the
  filesystem, so it has no owner and no mode, and every process in the namespace could connect
  and ask the plugin to unwrap DEKs.
- **gRPC server reflection was enabled in production.** It published the service schema to
  anything that could open the socket. `kube-apiserver` is compiled against the KMS v2 protobuf
  and the e2e suite passes `grpcurl -proto`, so nothing needed it.
- **The gRPC server accepted its library defaults for every resource bound** — 4 MiB per received
  message, unlimited sent, unlimited concurrent streams, no idle timeout. The largest legal
  KMS v2 message is about 34 kB, so messages are now capped at 64 kB in both directions, with
  concurrent streams, a connection timeout and a maximum idle time alongside.
- **`build.sh --dev` passed its branch argument through `eval`**, so any shell metacharacter in
  the value was executed. The `eval` bought nothing — `GOPROXY=direct` is an ordinary command
  prefix and the module query is a single argument. All three `eval`s in the script are gone,
  branch names are validated, and failures from `git switch` and `go get` now stop the build.

### Fixed

- **`serve rotation` opened the old KEK's token for the active KEK too.** `initRotatedProvider`
  built the active token's `crypto11.Config` from the `serve` flags, never used it, and passed
  the old KEK's configuration to `NewP11` as *both* the active and the rotation configuration. So
  `p.ctx` — the context that resolves the active KEK and performs every encryption — was opened
  against the old KEK's token, PIN and driver quirks. Where both KEKs live on one token the two
  configurations are identical and nothing is visibly wrong, which is why it survived: every
  rotation test in `test/e2e` and `test/integration` uses a single shared token by design. It
  broke exactly the case the second set of `--old-p11-*` flags exists for — an old KEK on another
  token or another HSM — where the active KEK would be looked up on the wrong token, and
  `--p11-pin`, `--p11-label`, `--p11-slot` and `--provider` were silently ignored in favour of
  their `--old-*` counterparts.

  The switch that builds a `crypto11.Config` was extracted to `newCrypto11Config`, so the two
  tokens are now built by one function from two disjoint sets of flags rather than by three
  copies of the same block; passing the wrong one no longer compiles.
  `TestInitRotatedProvider_ActiveTokenIsOpenedFromServeFlags` pins the wiring by giving the two
  tokens different PKCS #11 library paths and asserting which one is opened — no HSM required,
  since what is asserted is which path reaches crypto11, not that anything succeeds. An unknown
  `--provider` / `--old-provider` now also names the offending value instead of reporting a bare
  "unknown provider".
- **The documentation gave the `aes-gcm` IV as 96 bits.** It is 128 bits (16 bytes), crypto11's
  default `GCMIVLength`, which the plugin does not override; a JWE produced by the `aes-gcm`
  family carries a 16-byte IV. `docs/cryptographic-schemes.md` and the glossary entry for
  *Nonce* now give the size per family, and where each IV comes from. No code change.
- **`serve rotation` spun forever on a fatal gRPC listener error.** `grpcRotation` still carried
  the `goto START` loop that was removed from `grpcServe`: `grpc.Server.Serve` closes its
  listener before returning, so re-entering it failed instantly, and the loop turned one fatal
  `Accept` error into a tight CPU spin and a per-iteration `slog.Error` flood. The socket was
  already dead, so the process stayed up while serving nothing, and a supervisor saw no failure to
  restart. `serve rotation` now calls the same `grpcServe` as `serve` rather than a second copy,
  and its `RunE` returns the error instead of discarding it — the discarded error would have
  produced exit 0 even with the loop fixed.
- **The module builds on 32-bit targets (`linux/386`, `linux/arm`).** The
  minimum `pkcs11-go` is now
  [`v1.6.2`](https://github.com/eclipse-keypont/pkcs11-go/releases/tag/v1.6.2).
  That line carries the [`v1.4.2`](https://github.com/eclipse-keypont/pkcs11-go/releases/tag/v1.4.2)
  fix for four `CK_ULONG`-to-`size_t` conversions in the binding's cgo shim, which fail to
  compile under ILP32 only (`pkcs11-go#58`); `v1.5` adds an opt-in `pkcs11_system_headers`
  build tag for distributions that cannot vendor the OASIS headers, and `v1.6` normalises the
  generated constants, adding the NSS spellings of existing names and dropping NSS internals
  that are not PKCS #11 constants. Neither removes anything this plugin uses.
- **The 4-byte `CKA_VALUE_LEN` decoding is now tested.** That is the branch a
  32-bit target takes; it was previously unreachable on every architecture the
  suite ran on. The decoding moved out of `aesGcmAlgFromKey` into
  `aesGcmAlgFromValueLen`, with a table test covering both the 4- and 8-byte
  widths, wrong widths, an unsupported key length, and a 64-bit length that must
  not be truncated to its low half.

### Removed

- **`--auto-create` is gone.** The flag promised to generate the KEK on the token when it was
  missing, and could not: two independent things stopped it. `NewP11` resolves the KEK through
  `GetKeyIDAndLabel` (p11.go:204) *before* reaching the `if p.createKey` block (p11.go:289), and
  that resolution fails hard when the key is absent — which is the only situation auto-create
  exists for. Even reached directly, the block tested `foundDefaultDek == nil` after
  `crypto11.Context.FindKey`, which in crypto11 v2 returns an error rather than a nil key when
  nothing matches, so the branch was unreachable a second time over. The flag dates from the
  repository's first commit (September 2020), where it was shared with a `bootstrap` command
  ("Bootstrap/regenerate EST PKI") that went away with the Istio/EST code, and where the block
  still ran directly after `crypto11.Configure`; the KMS v2 rewrite inserted the KEK lookup in
  front of it and left it stranded. `providers.NewP11` loses its `createKey` parameter with it.

  Should key provisioning come back, it needs a design rather than this flag: the old code
  always generated a 256-bit AES secret key regardless of `--algorithm-family` (so it could not
  serve `rsa-oaep` or `ml-kem`), labelled it with a random UUID as `CKA_ID` instead of the
  requested `--p11-key-id`, and never created the separate HMAC key that `aes-cbc` needs. It
  would also have to cover `serve rotation`, where the key being created is the *new active*
  KEK while the old one keeps decrypting — which is precisely the moment a fresh key is wanted.

- **`--native-path` / `-p`, `--old-native-path` and `--old-socket` are gone.** All three were
  parsed and then ignored: `--native-path` has been in the CLI since the repository's first
  commit (September 2020) describing a "native provider (Files only)" that was never written —
  `pkg/providers/p11.go` is the only provider that has ever existed, and `--provider` accepts
  only `p11`, `softhsm`, `luna` and `dpod` — while `serve rotation` has always listened on the
  `--socket` of its parent `serve` command. Passing any of them now fails with "unknown flag"
  instead of silently doing nothing. They are also dropped from `configs/config.example.yaml`.

- **Four obsolete helpers under scripts/ are gone.** build.sh duplicated the Makefile build and debug targets and the docs/development.md branch recipe; start.sh hand-ran softhsm2-util before a serve that tools/create-dev-token and the token-bootstrapping test suites now cover; testdata/encryption-config.yaml was a KMS v1-era sample superseded by deployments/k8s/encryption-conf-kmsv2-unix-socket.yaml; cvclient-plugin-injector baked a proprietary client the Containerfile now bind-mounts at runtime.

### Changed

- **The Go dependency graph is refreshed to the current release of every module that has one.**
  `github.com/jedib0t/go-pretty/v6` v6.8.3 → v6.9.6, `github.com/knadh/koanf/v2` v2.3.8 →
  v2.4.1, `github.com/spf13/pflag` v1.0.10 → v1.1.0, `golang.org/x/term` v0.48.0 → v0.49.0
  (bringing `golang.org/x/sys` v0.50.0 → v0.51.0), `google.golang.org/grpc` v1.84.0 → v1.86.0
  and `k8s.io/kms` v0.37.1 → v0.38.0, with the indirect `golang.org/x/net` v0.64.0 → v0.65.0,
  `golang.org/x/text` v0.44.0 → v0.45.0, `github.com/mattn/go-runewidth` v0.0.31 → v0.0.33 and
  `google.golang.org/genproto/googleapis/rpc` refreshed alongside them. `crypto11/v2` v2.0.3,
  `pkcs11-go` v1.6.2, `gose` v1.0.0-rc.12, Cobra v1.10.2 and every other module in `go.mod`
  were already at their newest tag, so the request for this bump is satisfied by those.

  Two of them carry security fixes. grpc v1.85.1 releases a stream context and its deadline
  timer when an `InTapHandle` rejects an RPC, and v1.86.0 applies stream-level flow control to
  RPCs served through the experimental `grpc.Server.ServeHTTP`, so request data is no longer
  buffered without bound when the handler reads slowly. `k8s.io/kms` v0.37.2–v0.37.4 raised its
  `golang.org/x/net`/`golang.org/x/text` floors for the IDNA CVEs, and v0.38.0 is the next
  Kubernetes minor line; the only difference in `apis/v2` is the `protoc-gen-go` version stamp,
  so no API this plugin calls changed. `go build ./...`, `go vet ./...`, the unit suite,
  `golangci-lint`, `govulncheck` (no vulnerabilities found) and the SoftHSMv3 integration and
  e2e suites, including the AES-CBC HMAC and ML-KEM paths, all pass.

  **`gose` stays at `v1.0.0-rc.12`, and that is the whole point of doing this by hand.** A
  grouped "bump everything" PR moves it to `v1.0.0-rc9` and calls it an upgrade, because
  `rc9` and `rc.12` are not the same identifier scheme: the undotted tag is a single
  alphanumeric identifier that compares **above** `rc.12` (and above `rc10` and `rc11` too),
  so every tool that orders by SemVer — `go get -u`, Dependabot, a `go.mod` sort — reads the
  older build as the newer one. `v1.0.0-rc.12` is the newest gose release. See the
  `v1.0.0-rc11` entry below for the origin of the two schemes.

- **The KeyPont stack moves to its stable releases, now that `gose` v1.0.0 is tagged:**
  `github.com/eclipse-keypont/gose` v1.0.0-rc.12 → **v1.0.0** (first stable),
  `github.com/eclipse-keypont/crypto11/v2` v2.0.3 → **v2.0.4** and
  `github.com/eclipse-keypont/pkcs11-go` v1.6.2 → **v1.6.3**. crypto11 v2.0.4 raises its own
  pkcs11-go floor to v1.6.3, so naming all three keeps the stack on one binding. pkcs11-go
  v1.6.3 fixes the loader reading a function list as a `CK_FUNCTION_LIST_3_2` whenever a module
  reported 3.2 *or later* — a module whose default interface was 3.3 or 4.0 had every call sent
  through a layout nothing guarantees starts with the 3.2 one. No public API changed in any of
  the three, so the plugin code is untouched; `NOTICE.md` is regenerated against the new tags.
  This is a published-tags-only bump — no pseudo-version appears in `go.mod` — and it lands
  after the dependency-group refresh above.

  **`pflag v1.1.0` renders boolean flags differently in help**: `--debug[=true|false]` and
  `-h, --help[=true|false]` instead of the bare flag name (`spf13/pflag#453`). Nothing about
  parsing changed — `--debug` and `--debug=true` are still both accepted — but the terminal
  help and every generated page under `docs/cli-user-interface/markdown/` show the new
  spelling, so the regenerated reference is part of this change rather than drift.

- **`NOTICE.md` regenerated against the graph above.** `github.com/rivo/uniseg` v0.4.7 arrives
  indirectly through go-pretty v6.9.6, and the version URLs move with the individual bumps.
  Kept as its own change because it is produced by a tool rather than by the bump: `make
  notices` needs `go-licenses` **v2** (`github.com/google/go-licenses/v2@latest`). v1.6.0 —
  the newest v1 release — fails outright on this toolchain, reporting "Package … does not have
  module info" for every standard-library package (`google/go-licenses#128`), so the target has
  been unusable since the Go 1.26 stdlib layout regardless of any dependency change. Updating
  the `$(call require,…)` hint in the `notices` target to the v2 module path is left as separate
  work.

- **`gose v1.0.0-rc11 → v1.0.0-rc.12`.** That release moves gose to `crypto11/v2 v2.0.3`
  and `pkcs11-go v1.6.2`, the versions this branch names directly, so the declared graph
  matches what the build resolves instead of a gose still asking for the previous stack.
  No public API used by the plugin changed; the same release folds the 32-bit build fix
  and the `linux/386` + `linux/arm` CI legs into its `v1.0.0` changelog section.

- **`crypto11/v2` moved from v2.0.0 to `v2.0.3`.** That release raises crypto11's own
  minimum `pkcs11-go` to v1.6.2 — the version this branch moves to — so the whole stack resolves
  one binding rather than a newer `pkcs11-go` on top of a crypto11 that asked for v1.4.2. It
  changes no public API: it adds REUSE 3.3 headers and `LICENSES/`, collapses the local checks
  into `make precommit`, and adds `make repack-check` for the Debian repack. `internal/pool`
  stays Apache-2.0 and the module stays MIT, so `NOTICE.md` only follows the tags.

- **Go bumped from 1.27.3 to 1.27.5** (`go` directive in `go.mod`, `.go-version`, the
  `GOLANG_VERSION` build arg in the `Containerfile`, and the version references in
  `docs/installation.md`). Both patch releases in between are security releases: go1.27.4 fixes
  `GO-2026-6859` ("HTTP/1 server crash due to `MaxBytesReader` header race in `net/http`"), and
  go1.27.5 fixes `GO-2026-7038` (excessive memory consumption from unused JSON errors in
  `encoding/json`), `GO-2026-7051` (excessive CPU consumption in IDNA processing in `net/http`)
  and `GO-2026-7052` (excessive CPU usage in `ReverseProxy` when forwarding many trailers).
  `govulncheck` reported all four on go1.27.3.

- **`golang.org/x/net` raised from `v0.61.0` to `v0.64.0`.** The vendored copy carries its own
  fixes for `GO-2026-7051` and `GO-2026-7052`, which `govulncheck` reported against `v0.61.0`
  independently of the toolchain. The indirect `golang.org/x/sys`, `golang.org/x/text` and
  `golang.org/x/term` moves with it.

- **`NOTICE.md` regenerated.** The committed copy still named `crypto11/v2 v2.0.0-rc10`, left
  behind by the previous dependency refresh; it now reflects `go.mod` and the `golang.org/x/`
  versions above.

- **`--algorithm-family=rsa-oaep` is deprecated for new keys and now says so at startup.**
  RSA-OAEP is not post-quantum safe — Shor's algorithm recovers an RSA-wrapped DEK once a
  cryptographically relevant quantum computer exists — so a `WARN` line is logged as soon as the
  family is selected, naming `ml-kem` (post-quantum key establishment, FIPS 203) and `aes-gcm`
  (symmetric KEK, no RSA involved) as the replacements, and pointing at the migration procedure.
  `serve rotation --old-algorithm-family=rsa-oaep` logs its own warning, worded as the expected
  state while migrating rather than as a mistake: keeping the old KEK is the only way to read what
  was written under it. Nothing is removed and no data becomes unreadable — the family still works,
  and the `algorithm-family` annotation on every object already records `rsa-oaep`, so the objects
  that need rewriting are identifiable. The flag help, the README and
  `docs/cryptographic-schemes.md` carry the same notice.

- **Eclipse KeyPont dependencies bumped to the newest tag in each project: `crypto11/v2` to
  `v2.0.0-rc10`, `gose` to `v1.0.0-rc11` and `pkcs11-go` to `v1.4.0`.** `crypto11` `rc10`
  deprecates its `Cka*` attribute aliases in favour of pkcs11-go's `CKA_*` constants, so
  staticcheck reported `SA1019` at all 19 places the plugin, its tests and
  `tools/create-dev-token` used them; they now name `cryptoki.CKA_*` directly. Each alias is
  defined as `AttributeType(pkcs11.CKA_*)` and `AttributeType` is `uint`, so this changes a name
  and nothing else.
  The three versions are co-selected, not overridden: `gose v1.0.0-rc11` is the release that
  declares `crypto11 v2.0.0-rc10`, which is what makes the newest `crypto11` reachable at all.
  Note that these tags cannot be reached with `go get -u`: a prerelease is ordered by its
  alphanumeric identifier, so `rc10` and `rc11` sort **below** `rc9` and `rc8`, and `go get -u`
  will happily settle on an older build. KeyPont needs dot-separated prerelease identifiers
  (`v2.0.0-rc.10`) for `-u` to see them.
- **Go bumped from 1.27.2 to 1.27.3** (`go` directive in `go.mod`, `.go-version`, the
  `GOLANG_VERSION` build arg in the `Containerfile`, and the version references in
  `docs/installation.md`). go1.27.3 is a patch release that fixes the `crypto/x509`
  standard-library vulnerability `GO-2026-6809` ("distrust compromised intermediate
  certificates") flagged by `govulncheck` on go1.27.2.
- **CLI help reviewed end to end.** Every `Short`, `Long`, example and flag description was
  rewritten to say what the command actually does. The notable corrections:
  - the root command described itself as "Thales KMS Server for K8S" and never mentioned that
    the plugin supports KEK rotation at all; it now names both ways to serve, so
    `serve rotation` is discoverable from the first screen;
  - every `serve` example was un-pasteable — the first line ended without a `\`, so a shell ran
    `k8s-kms-plugin` on its own and then `serve …` as a separate command;
  - examples no longer pass `--p11-pin` on the command line, which any user on the host can read
    out of `ps`; they use `K8S_KMS_PLUGIN_SERVE_P11_PIN` or the interactive prompt;
  - `--config` advertised the environment variable `K8S_KMS_PLUGIN_CONFIG_FILE`, which does not
    exist (it is `K8S_KMS_PLUGIN_CONFIG`), and a default of `k8s-kms-plugin.config.yaml`, which
    was never searched for (the searched name is `k8s-kms-plugin.conf.{yaml,yml,json,toml}`);
  - the `serve` and `serve rotation` help pinned `k8s.io/kms@v0.34.1` while the module is on
    v0.36.3, and pointed at a repository-relative path an installed binary cannot resolve;
  - **pkg.go.dev links are now uniform and unpinned everywhere.** Three links had drifted to two
    stale versions — `k8s.io/kms@v0.34.1` in `README.md` and `k8s.io/kms@v0.31.3` twice in a
    `pkg/providers/p11.go` doc comment — while `go.mod` was on v0.36.3 and the other ~18 links
    already used the unpinned form. They all use `https://pkg.go.dev/k8s.io/kms/apis/v2` now,
    which follows the module, and `make check-doc-links` fails on a pinned pkg.go.dev URL in
    Markdown or in a Go doc comment so they cannot drift apart again. A stray backtick inside a
    `StatusRequest` link in `docs/kubernetes-guides/k3s-kubernetes.md` is fixed too;
  - `serve rotation` called itself "k8s-kms-pluginc".
  The scattered, inconsistent `Env var: …` suffixes are replaced by one line under the flags
  explaining how every flag maps to an environment variable and a config file key.
- **Help output is styled and wrapped.** Section headers, command names and flag names are
  bolded, defaults and example comments dimmed, and flag descriptions wrapped to the terminal
  width (capped at 110 columns, honouring `COLUMNS`). Styling is applied to the rendered help
  only, never to the stored strings, so shell completion, the `docs` command and the generated
  flag table are byte-for-byte unaffected; `NO_COLOR`, `CLICOLOR_FORCE` and a non-terminal
  stdout are all honoured. The subcommand list now comes before the examples, so
  `serve rotation` is not buried under a page of example command lines.
- **Shell completion classifies every flag.** Values that cannot be guessed — PINs, CKA_LABELs,
  hex CKA_IDs, slot numbers — no longer fall back to offering file names; `--p11-lib` and
  `--old-p11-lib` complete shared libraries, `--config` completes the configuration formats that
  are actually parsed, and `--output-dir` completes directories.
- **A runtime failure no longer prints the usage screen.** An unreachable token or a socket that
  cannot be bound is not a usage mistake, so it now produces a single error line; flag parsing,
  required flags and mutually exclusive groups still print usage. The error is also printed once
  rather than twice, and on stderr rather than stdout.
- **`make doc` is reproducible again**, which is what the CI freshness check assumes. Cobra's
  "Auto generated by spf13/cobra on <date>" footer stamped the run date into all twelve
  generated pages, so the check failed on any day but the one they were last committed
  (`DisableAutoGenTag`), and `--provenance`'s default was rendered from `GITHUB_ACTIONS`, so the
  pages differed between CI and a laptop (its `DefValue` now carries a stable placeholder, the
  same treatment `--output-dir` already had).
- **Configuration resolution moved from [Viper](https://github.com/spf13/viper) to
  [koanf](https://github.com/knadh/koanf)**, keeping Cobra for the commands and flags. The user
  contract is unchanged: the same flags, the same `K8S_KMS_PLUGIN_*` environment variables, the
  same config file sections, resolved with the same priority — CLI flags > environment variables >
  configuration file > defaults. Configuration files keep mirroring the command hierarchy
  (`k8s-kms-plugin.serve.rotation.old-p11-pin`), as do the environment variables
  (`K8S_KMS_PLUGIN_SERVE_ROTATION_OLD_P11_PIN`). YAML, TOML and JSON are still accepted, and the
  config file is still discovered from `--config`, then `K8S_KMS_PLUGIN_CONFIG`, then
  `k8s-kms-plugin.conf.{yaml,yml,json,toml}` in `$HOME` or `$HOME/.config/k8s-kms-plugin/`.
- `viper-patch-sub.go` is gone, and with it the workaround it existed for: `viper.Sub("section")`
  dropped the flag/env/default priority chain, so `UnmarshalSubMergedE` had to merge a config
  subsection back into the global Viper config layer before unmarshalling it. koanf layers the
  providers explicitly — config file section, then environment, then flags — so a subsection is
  just another layer and the ordering is stated in one place. The new
  [`config.go`](cmd/k8s-kms-plugin/cmd/config.go) replaces it.
- The one workaround that survives is cobra's, not Viper's: `MarkFlagsOneRequired` and
  `MarkFlagsMutuallyExclusive` decide from whether a flag was typed on the command line, so a value
  arriving through an environment variable or the config file is still written back into the cobra
  flag set. It is now applied only to values a user actually provided, so a config file restating a
  default (`debug: false`) no longer marks that flag as set — which previously could collide with
  the flag it is mutually exclusive with.
- `--debug` now selects the debug level from its resolved *value* rather than from the fact that it
  was passed, so `--debug=false` no longer forces debug logging.
- The per-command flag structs and their validators were renamed accordingly: `ViperFlagsServe` →
  `ServeFlags`, `ViperFlagsRotation` → `RotationFlags`, `ViperFlagsRoot`/`ViperFlagsVersion`/
  `ViperFlagsDocs` likewise, and `sanitizeViperFlagsServe` / `sanitizeViperFlagsRotation` →
  `sanitizeServeFlags` / `sanitizeRotationFlags`. Their struct tags moved from `mapstructure` to
  `koanf`. These are internal names; no CLI, environment variable or config file key changed.
- Dependencies: `github.com/spf13/viper` and `github.com/mitchellh/go-homedir` (archived) are out —
  the home directory now comes from `os.UserHomeDir`. `github.com/knadh/koanf/v2` and its yaml,
  toml, json, env, posflag and confmap modules are in.
- **Go bumped from 1.27.1 to 1.27.2** (`go` directive in `go.mod`, `.go-version`, the
  `GOLANG_VERSION` build arg in the `Containerfile`, and the version references in
  `docs/installation.md`). go1.27.2 is a patch release that fixes the `net/http` and
  `net/http/internal/http2` standard-library vulnerabilities flagged by `govulncheck` on
  1.27.1.
- **Transitive dependencies refreshed** with `go get -u ./...` alongside the Go bump:
  `golang.org/x/net` v0.59.0 → v0.61.0, `golang.org/x/sys` v0.48.0 → v0.49.0,
  `golang.org/x/term` v0.46.0 → v0.47.0, `golang.org/x/text` v0.42.0 → v0.43.0,
  `github.com/knadh/koanf/v2` v2.3.7 → v2.3.8, `github.com/lmittmann/tint` v1.2.0 → v1.2.1,
  `github.com/mattn/go-runewidth` v0.0.30 → v0.0.31,
  `google.golang.org/genproto/googleapis/rpc` and `google.golang.org/protobuf` v1.36.12.
  The `golang.org/x/net` bump clears the four `govulncheck` findings that go1.27.2 alone did
  not address; `govulncheck` now reports no vulnerabilities.
- **`gosec` pinned to a `master` commit** (`7157726`, `x/tools` v0.52.0) in
  `.github/workflows/gosec.yml` and the `Makefile`, instead of the v2.29.0 release. The
  v2.29.0 release links `golang.org/x/tools` v0.49.0, which cannot decode the go1.27.2
  export data (version 5 is greater than the maximum supported version 4) and fails the
  scan with an import error. Move back to a tagged release once one ships
  `x/tools` >= v0.50.0.

### CI/CD & supply chain

- **Security scanning is split into dedicated workflows.** The single `security.yaml` is
  replaced by `govulncheck.yml` (Go vuln DB), `codeql.yml` (SAST) and `trivy.yml`
  (filesystem & container image CVEs), matching the layout used by pkcs11-go and crypto11.
  Each workflow now has its own status badge in the README, so a failure in one scanner no
  longer masks the others. The `gosec.yml` scan is unchanged.

- **The `govulncheck` SARIF upload no longer fails when it has something to report.** The
  job ran `govulncheck -format sarif` and uploaded the result with `upload-sarif`, but
  govulncheck emits one `Stack` per finding without deduplication, so a vulnerable symbol
  reachable through several call stacks produced byte-identical `Stack` objects. SARIF
  2.1.0 declares `result.stacks` with `uniqueItems: true`, and GitHub rejected the file
  with `instance.runs[0].results[N].stacks contains duplicate item` — the job failed
  exactly when it had findings, and passed when it had none. A `jq` step now drops the
  duplicate stacks (order-preserving) before the upload, so findings still reach the
  Security tab. Upstream `golang/vuln` has not fixed `stacks()` as of the pinned revision.

- **CI builds `linux/386` and `linux/arm` (armv7) in addition to amd64.** The
  plugin links the PKCS#11 stack through cgo, so an ILP32-only break in the
  binding underneath it could not be seen by an amd64-only matrix. Both entries
  run `go vet ./...` and `go build ./...` with `CGO_ENABLED=1` forced, since it
  defaults to `0` for a cross target.

## v1.0.0 — first stable release: KMS v2, PKCS#11 v3.2 and ML-KEM

`k8s-kms-plugin` has been on `0.x` since its start, with no stability contract. v1.0.0 is its first
stable release: it moves from the deprecated Kubernetes KMS v1 API to KMS v2 (with key rotation),
replaces its PKCS#11 binding, and adds post-quantum ML-KEM support. It is now part of
[Eclipse KeySealer](https://projects.eclipse.org/projects/technology.keysealer), consuming
[crypto11](https://github.com/eclipse-keypont/crypto11), [gose](https://github.com/eclipse-keypont/gose)
and [pkcs11-go](https://github.com/eclipse-keypont/pkcs11-go) from the
[Eclipse KeyPont](https://projects.eclipse.org/projects/technology.keypont) project.

### Breaking changes

- **Dropped Kubernetes KMS v1 support.** Only the [KMS v2 API](https://pkg.go.dev/k8s.io/kms/apis/v2)
  is served now, since KMS v1 is deprecated as of Kubernetes v1.28 and disabled by default since
  v1.29. `serve rotation` adds key-rotation operations on top of KMS v2.
- **PKCS#11 binding replaced**: `miekg/pkcs11` is out, [`eclipse-keypont/pkcs11-go`](https://pkg.go.dev/github.com/eclipse-keypont/pkcs11-go)
  is in (via `crypto11/v2`), bringing PKCS#11 v3.2 support.
- **`--algorithm` renamed to `--algorithm-family`** (and `--old-algorithm` to
  `--old-algorithm-family`, now explicitly required for rotation). `Algorithm` became a typed
  `AlgorithmFamily` string with `AlgAESGCM` / `AlgAESCBC` / `AlgRSAOAEP` / `AlgMLKEM` constants,
  validated at parse time via `pflag.Value` instead of an ad hoc `algFromString`.
- **gRPC transport is unix-socket only.** The TCP/TLS gRPC server option was removed, since
  Kubernetes KMS v2 only supports gRPC over a local unix socket.
- **PKCS#11 environment variables standardized** to `PKCS11_MODULE` / `PKCS11_PIN` / `PKCS11_TOKEN`.
- **Istio integration removed** (proxy/mesh-specific code, docs and tests) to keep the plugin
  focused on its core KMS v2 / PKCS#11 responsibility.
- Dependencies moved off the `ThalesGroup` fork paths: `github.com/ThalesGroup/crypto11` →
  `github.com/eclipse-keypont/crypto11/v2`, `github.com/ThalesGroup/gose` →
  `github.com/eclipse-keypont/gose`, both now consumed as published releases (no `replace`
  directives).
- Repository and Go module path moved from `github.com/ThalesGroup/k8s-kms-plugin` to
  `github.com/eclipse-keysealer/k8s-kms-plugin`.
- **Release artifacts are signed with Sigstore bundles instead of detached `.sig` / `.pem` files.**
  Each binary, package, SBOM and `checksums.txt` now ships a single `<artifact>-keyless.bundle.json`
  holding the signature, the Fulcio certificate and the Rekor inclusion proof together. Verification
  changes from `cosign verify-blob --certificate … --signature …` to
  `cosign verify-blob --bundle <artifact>-keyless.bundle.json …`, and requires **cosign v3 or later**.
  cosign v3 removed the `--output-signature` / `--output-certificate` flags that produced the old
  pair, so this is the only supported output format going forward.

### Added

- **Post-quantum ML-KEM support** (`--algorithm-family ml-kem`): ML-KEM-512/768/1024 hybrid
  encryption (CRYSTALS-Kyber / FIPS 203), with the KEM ciphertext carried in KMS v2 annotations
  instead of inside the JWE.
- **RSA-OAEP support**, including RSA-3072 and RSA-4096 key sizes.
- Interactive PKCS#11 PIN entry (prompted, instead of only via flag/env var).
- `create-dev-token`, a standalone CLI tool to provision a dev PKCS#11 token pre-populated with
  keys for every supported algorithm family (AES-GCM, AES-CBC+HMAC, RSA-OAEP, ML-KEM), with a
  `--socket` flag and its own `--version` output; built in CI alongside the main plugin.
- End-to-end `serve rotation` tests covering all 16 old/new algorithm-family combinations.
- A Cryptography Bill of Materials-style Notices generator (`go-licenses`-based `NOTICE.md`).
- CI workflows for build, lint, secret scanning (GitHub native) and OpenSSF Scorecard; `make lint-fix`
  Makefile target.

### Fixed

- **RSA-OAEP JWEs are now portable** (via gose `v1.0.0-rc2`). RFC 7518 §4.3 defines `RSA-OAEP` as
  RSAES-OAEP with SHA-1 and `RSA-OAEP-256` as the SHA-256 variant; the plugin advertised
  `RSA-OAEP` while wrapping the CEK with SHA-256, so a conformant recipient derived SHA-1 and
  failed to unwrap. The protected header now reads `RSA-OAEP-256`. Objects encrypted by earlier
  versions remain readable — the plugin passes an explicit SHA-256 to `Decrypt` rather than
  deriving the digest from the header — so **no re-encryption of data at rest is required**.
- **Concurrent map access / race condition** in the P11 provider under concurrent encrypt/decrypt
  requests.
- **AES-CBC+HMAC key type bug**: `CKK_AES` does not allow `CKM_SHA256_HMAC` — the HMAC key must be
  `CKK_GENERIC_SECRET` with `CKA_SIGN=true`. Fixed in both the provider and the integration tests.
- Key-rotation label bug: the `kid` parameter was not threaded through `makeAeadKey`, so callers
  could not select between the active key label and the old key label during rotation.
- Hardened user input validation/sanitization on CLI flags, config file values and environment
  variables (`sanitizeViperFlagsServe` / `sanitizeViperFlagsRotation`, called from each command's
  `PersistentPreRunE`).

### Changed

- CLI flag resolution now goes through Viper with an explicit priority: CLI flags > environment
  variables > configuration file > defaults.
- Logging switched from `logrus` to the standard library `log/slog`, with a custom "trace" level
  for verbose diagnostics.
- Go toolchain updated progressively from 1.23.6 to 1.26.4, alongside each `gose`/`crypto11`
  dependency bump.
- Full `golangci-lint` cleanup across the codebase (errcheck, gosec, revive var-naming/copyloopvar,
  package-comment and stutter findings).
- Obsolete build tooling removed and the Makefile modernised (`prototool` dropped, deprecated Ko
  repository list removed).

### CI/CD & supply chain

- Release pipeline restructured; all third-party GitHub Actions updated, Trivy and Syft bumped.
- Blob signing migrated to the Sigstore bundle format (see Breaking changes): the `signs` blocks in
  `.goreleaser.yml` now pass `--bundle` to `cosign sign-blob`, which is required by cosign v3 and is
  what `sigstore/cosign-installer` now provides.
- Reference to the project's Eclipse Foundation donation added to project docs.
- `govulncheck` now runs the `golang.org/x/vuln` tool directly (pinned) instead of
  `golang/govulncheck-action`, whose internal `actions/checkout` collided with the workflow's own
  checkout on the `Authorization` header (`git` error 400).

## Pre-1.0 (`ThalesGroup` era, v0.x)

Originally maintained at `github.com/ThalesGroup/k8s-kms-plugin`, serving the (now removed) KMS v1
API on `miekg/pkcs11`. Notable tagged milestones:

- **v0.5.0** (2020-07-18): early KMS v1 plugin.
- **v0.6.0** (2024-02-14) / **v0.6.0-alpha**, **v0.6.1-alpha** (2025-09-30): pre-KMS v2 iterations.
- **0.7.0** (2025-11-21): last release before the KMS v2 / PKCS#11 v3.2 / ML-KEM work in this file.
- Assorted `v0.7.0-test-*` / `v0.8.0-test-*` / `v0.9.0-test-ci-1` tags: CI/build-pipeline
  validation tags, not functional releases.

Full commit history for this era is available via `git log 0.7.0` or the
[GitHub Releases](https://github.com/eclipse-keysealer/k8s-kms-plugin/releases) page.
