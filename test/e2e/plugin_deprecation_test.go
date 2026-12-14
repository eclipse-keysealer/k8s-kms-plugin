// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
// SPDX-License-Identifier: MIT

package e2e

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// RSA-OAEP is deprecated for new keys, and the plugin says so at startup. These are the strings a
// user reads on stderr; they are asserted verbatim so that rewording the notice cannot silently
// drop the deprecation without this file failing. The wording lives in
// cmd/k8s-kms-plugin/cmd/deprecation.go.
const (
	// activeDeprecationNotice is logged by `serve` when --algorithm-family=rsa-oaep.
	activeDeprecationNotice = "--algorithm-family=rsa-oaep is deprecated"
	// oldKEKDeprecationNotice is logged by `serve rotation` when --old-algorithm-family=rsa-oaep.
	oldKEKDeprecationNotice = "the old KEK uses the deprecated rsa-oaep family"
	// deprecationMarker is the substring shared by both notices, used for the negative assertions:
	// any family that is not RSA-OAEP must log neither.
	deprecationMarker = "is deprecated"
)

// noticePollBudget is how long the log is polled for a notice. The notices are written before the
// unix socket exists, so a caller that has already passed waitForSocket normally finds them on the
// first read; the budget is there so the assertion does not depend on that ordering holding forever.
const noticePollBudget = 5 * time.Second

// requireDeprecationNotice asserts that proc logged every one of want. Call it after the plugin is
// serving: the notice is emitted during flag sanitisation, which precedes the socket.
func requireDeprecationNotice(t *testing.T, proc *pluginProcess, want ...string) {
	t.Helper()
	for _, substr := range want {
		assert.Eventuallyf(t, func() bool { return proc.logContains(substr) },
			noticePollBudget, 100*time.Millisecond,
			"plugin log does not contain %q", substr)
	}
}

// requireNoDeprecationNotice asserts that proc logged neither deprecation notice. Call it only once
// the plugin has already served a request: a warning that has not been written *yet* would pass a
// check made too early, so the absence is only meaningful after the startup path has demonstrably
// completed.
func requireNoDeprecationNotice(t *testing.T, proc *pluginProcess) {
	t.Helper()
	assert.Falsef(t, proc.logContains(deprecationMarker),
		"a non-RSA-OAEP plugin logged a deprecation notice")
}
