// SPDX-FileCopyrightText: 2026 Thales Group and the k8s-kms-plugin Contributors
// SPDX-FileCopyrightText: 2026 Contributors to the Eclipse KeySealer project
// SPDX-License-Identifier: MIT

package providers

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/eclipse-keypont/gose/jose"
)

// nativeULong encodes v the way a module with a CK_ULONG of the given width
// writes it: native byte order, 4 bytes on an ILP32 target, 8 under LP64.
func nativeULong(v uint64, width int) []byte {
	b := make([]byte, width)
	if width == 4 {
		binary.NativeEndian.PutUint32(b, uint32(v))
		return b
	}
	binary.NativeEndian.PutUint64(b, v)
	return b
}

func TestAESGCMAlgFromValueLen(t *testing.T) {
	// CKA_VALUE_LEN crosses the binding as raw CK_ULONG bytes, so both widths
	// have to decode: 8 is what an LP64 amd64 test run sees, 4 is what a 32-bit
	// target sees, and the 4-byte branch used to be dead code on every
	// architecture the test suite ran on.
	for _, tc := range []struct {
		name  string
		value []byte
		want  jose.Alg
	}{
		{"4-byte 16", nativeULong(16, 4), jose.AlgA128GCM},
		{"4-byte 24", nativeULong(24, 4), jose.AlgA192GCM},
		{"4-byte 32", nativeULong(32, 4), jose.AlgA256GCM},
		{"8-byte 16", nativeULong(16, 8), jose.AlgA128GCM},
		{"8-byte 24", nativeULong(24, 8), jose.AlgA192GCM},
		{"8-byte 32", nativeULong(32, 8), jose.AlgA256GCM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := aesGcmAlgFromValueLen(tc.value)
			if err != nil {
				t.Fatalf("aesGcmAlgFromValueLen(%v) returned %v", tc.value, err)
			}
			if got != tc.want {
				t.Fatalf("aesGcmAlgFromValueLen(%v) = %q, want %q", tc.value, got, tc.want)
			}
		})
	}
}

func TestAESGCMAlgFromValueLenRejectsOtherLengths(t *testing.T) {
	// A width the attribute cannot have must be reported as such, not decoded as
	// a key length, and a valid width with an unsupported value must say so.
	for _, tc := range []struct {
		name    string
		value   []byte
		wantErr string
	}{
		{"nil", nil, "unexpected CKA_VALUE_LEN size 0"},
		{"3 bytes", []byte{0, 0, 32}, "unexpected CKA_VALUE_LEN size 3"},
		{"5 bytes", append(nativeULong(32, 4), 0), "unexpected CKA_VALUE_LEN size 5"},
		{"9 bytes", append(nativeULong(32, 8), 0), "unexpected CKA_VALUE_LEN size 9"},
		{"4-byte 20", nativeULong(20, 4), "unsupported AES key length 20 bytes"},
		{"8-byte 20", nativeULong(20, 8), "unsupported AES key length 20 bytes"},
		{"4-byte 0", nativeULong(0, 4), "unsupported AES key length 0 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := aesGcmAlgFromValueLen(tc.value)
			if err == nil {
				t.Fatalf("aesGcmAlgFromValueLen(%v) did not return an error", tc.value)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("aesGcmAlgFromValueLen(%v) error = %q, want it to contain %q",
					tc.value, err, tc.wantErr)
			}
		})
	}
}

// TestAESGCMAlgFromValueLenIsNotValueTruncated guards the 4-byte branch against
// a decode that drops the high half of a 64-bit value: 0x1_0000_0000 truncated
// to its low 32 bits reads as 0, and would then have to be rejected on length
// rather than silently accepted.
func TestAESGCMAlgFromValueLenIsNotValueTruncated(t *testing.T) {
	_, err := aesGcmAlgFromValueLen(nativeULong(1<<32, 8))
	if err == nil {
		t.Fatal("a 64-bit CKA_VALUE_LEN of 2^32 was accepted")
	}
	if !strings.Contains(err.Error(), "unsupported AES key length 4294967296 bytes") {
		t.Fatalf("error = %q, want it to name the full 64-bit length", err)
	}
}
