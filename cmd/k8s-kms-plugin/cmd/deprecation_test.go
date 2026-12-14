// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
// SPDX-License-Identifier: MIT

package cmd

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureLogs redirects the default logger to a buffer for the duration of the test and returns
// what was written to it. The notices under test are emitted through slog's default logger, which
// is exactly what a user reads on stderr, so the test asserts on the rendered line rather than on
// a return value.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

// TestSanitizeServeFlags_WarnsOnRSAAOEP verifies that selecting the deprecated family for the
// active KEK is announced, and that the notice names the replacement families. Without the second
// half the warning is an obstacle with no way out of it.
func TestSanitizeServeFlags_WarnsOnRSAAOEP(t *testing.T) {
	logs := captureLogs(t)

	f := &ServeFlags{AlgorithmFamily: "rsa-oaep", SocketPath: "/run/k8s-kms-plugin.sock"}
	require.NoError(t, sanitizeServeFlags(f))

	out := logs.String()
	assert.Contains(t, out, "level=WARN")
	assert.Contains(t, out, "--algorithm-family=rsa-oaep is deprecated")
	assert.Contains(t, out, "ml-kem")
	assert.Contains(t, out, "aes-gcm")
	assert.Contains(t, out, "post-quantum")
	// The urgency claim is part of the message, not decoration: the deprecation rests on the
	// timeline being uncertain, so a rewrite that drops it would quietly weaken the reasoning.
	assert.Contains(t, out, "accelerated by AI frontier models")
}

// TestSanitizeServeFlags_NoWarningForOtherFamilies verifies the notice is specific to RSA-OAEP: a
// warning printed for every family would be trained out of the operator within a week.
func TestSanitizeServeFlags_NoWarningForOtherFamilies(t *testing.T) {
	for _, family := range []string{"aes-gcm", "aes-cbc", "ml-kem"} {
		t.Run(family, func(t *testing.T) {
			logs := captureLogs(t)

			f := &ServeFlags{AlgorithmFamily: family, SocketPath: "/run/k8s-kms-plugin.sock"}
			require.NoError(t, sanitizeServeFlags(f))

			assert.NotContains(t, logs.String(), "deprecated")
		})
	}
}

// TestSanitizeServeFlags_NoWarningOnInvalidFamily verifies the notice is not printed for a value
// that is rejected outright: the caller gets an error, and a warning about a different family
// would be noise next to it.
func TestSanitizeServeFlags_NoWarningOnInvalidFamily(t *testing.T) {
	logs := captureLogs(t)

	f := &ServeFlags{AlgorithmFamily: "rsa-oaep-256", SocketPath: "/run/k8s-kms-plugin.sock"}
	require.Error(t, sanitizeServeFlags(f))

	assert.NotContains(t, logs.String(), "deprecated")
}

// TestSanitizeRotationFlags_WarnsOnRSAAOEPOldKEK verifies the rotation notice is emitted for an old
// KEK under the deprecated family, and that it says the situation is expected rather than asking
// the operator to change the flag — keeping it is the only way to read the data.
func TestSanitizeRotationFlags_WarnsOnRSAAOEPOldKEK(t *testing.T) {
	logs := captureLogs(t)

	f := &RotationFlags{OldAlgorithmFamily: "rsa-oaep"}
	require.NoError(t, sanitizeRotationFlags(f))

	out := logs.String()
	assert.Contains(t, out, "level=WARN")
	assert.Contains(t, out, "--old-algorithm-family")
	assert.Contains(t, out, "expected while migrating")
	assert.Contains(t, out, "ml-kem")
}

// TestSanitizeRotationFlags_NoWarningForOtherFamilies verifies the rotation notice is silent for
// every family that is not deprecated.
func TestSanitizeRotationFlags_NoWarningForOtherFamilies(t *testing.T) {
	for _, family := range []string{"aes-gcm", "aes-cbc", "ml-kem"} {
		t.Run(family, func(t *testing.T) {
			logs := captureLogs(t)

			f := &RotationFlags{OldAlgorithmFamily: family}
			require.NoError(t, sanitizeRotationFlags(f))

			assert.NotContains(t, logs.String(), "deprecated")
		})
	}
}

// TestAlgorithmFamilyHelp_MarksRSAAOEPDeprecated verifies the deprecation is visible without
// running the plugin: `serve --help` is where an operator picks the value in the first place, and
// docs/cli-user-interface is generated from the same string, so the two cannot disagree.
func TestAlgorithmFamilyHelp_MarksRSAAOEPDeprecated(t *testing.T) {
	serveUsage := serveCmd.PersistentFlags().Lookup("algorithm-family").Usage
	assert.True(t, strings.Contains(serveUsage, "rsa-oaep (deprecated"), "serve --algorithm-family usage: %q", serveUsage)

	rotationUsage := rotationCmd.Flags().Lookup("old-algorithm-family").Usage
	assert.True(t, strings.Contains(rotationUsage, "rsa-oaep (deprecated"), "serve rotation --old-algorithm-family usage: %q", rotationUsage)
}
