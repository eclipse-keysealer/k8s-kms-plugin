// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
// SPDX-License-Identifier: MIT

package cmd

import "log/slog"

// The two notices below exist because RSA-OAEP is the one algorithm family this plugin supports
// that a reader might reasonably have picked from a tutorial and left in place. It still works and
// it stays supported: dropping it would strand every object already wrapped under it, and a KMS
// plugin must never lose the ability to read its own data at rest. What it must not be is a silent
// choice, so selecting it is announced once at startup — the only moment an operator is looking —
// with what to use instead.
//
// The warning is emitted from the flag sanitizers rather than from the provider constructor.
// NewP11 is a library constructor that both `serve` and `serve rotation` call for two different
// KEKs; a warning there would print twice for one process and once more per rotation target,
// while the sanitizers run exactly once per KEK the process actually uses.
const (
	// rsaOAEPDeprecationReason is the claim that makes the family a poor choice, shared by both
	// notices: it is a property of the algorithm, not of where it was selected.
	rsaOAEPDeprecationReason = "RSA-OAEP is not post-quantum safe — key encapsulation under RSA is " +
		"broken by Shor's algorithm, so every DEK wrapped with it becomes recoverable once a " +
		"cryptographically relevant quantum computer exists, and that timeline may be accelerated " +
		"by AI frontier models"

	// rsaOAEPDeprecationDocs points at the section that documents the construction, the wire
	// format, and how to move off it.
	rsaOAEPDeprecationDocs = "docs/cryptographic-schemes.md#rsa-oaep"
)

// warnDeprecatedActiveAlgorithmFamily announces that the KEK used for encryption is RSA-OAEP.
//
// This is the warning that matters: the active family is what every object written from now on is
// wrapped with, so it is the one worth interrupting the operator over.
func warnDeprecatedActiveAlgorithmFamily(fam AlgorithmFamily) {
	if fam != AlgorithmFamilyRSAOAEP {
		return
	}
	slog.Warn("--algorithm-family=rsa-oaep is deprecated",
		"flag", "--algorithm-family",
		"algorithm_family", string(fam),
		"reason", rsaOAEPDeprecationReason,
		"action", "use --algorithm-family=ml-kem (post-quantum key establishment, FIPS 203) or "+
			"--algorithm-family=aes-gcm (symmetric KEK, no RSA involved); see the rsa-oaep section "+
			"of "+rsaOAEPDeprecationDocs+" for how to migrate",
	)
}

// warnDeprecatedOldAlgorithmFamily announces that the KEK being rotated *away from* is RSA-OAEP.
//
// This one is informational rather than an instruction to change anything: keeping
// --old-algorithm-family=rsa-oaep is the only way to read data written under that key, and it is
// exactly what a migration off RSA-OAEP looks like from the plugin's side. The notice says so, so
// that an operator who has already followed the advice is not told to stop.
func warnDeprecatedOldAlgorithmFamily(fam AlgorithmFamily) {
	if fam != AlgorithmFamilyRSAOAEP {
		return
	}
	slog.Warn("the old KEK uses the deprecated rsa-oaep family",
		"flag", "--old-algorithm-family",
		"algorithm_family", string(fam),
		"reason", rsaOAEPDeprecationReason,
		"action", "expected while migrating: this KEK only decrypts. Make sure --algorithm-family "+
			"is ml-kem or aes-gcm, keep the old KEK until kube-apiserver has rewritten every "+
			"object, then drop it",
	)
}
