package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// parseSID converts a binary Active Directory objectSid value into its string
// representation (e.g. "S-1-5-21-...-1110"). The binary format is:
//
//	byte  0      : revision
//	byte  1      : sub-authority count (N)
//	bytes 2-7    : 48-bit identifier authority, big-endian
//	bytes 8..    : N sub-authorities, each a 32-bit little-endian value
//
// This mirrors System.Security.Principal.SecurityIdentifier in the PowerShell
// collector.
func parseSID(b []byte) (string, error) {
	if len(b) < 8 {
		return "", fmt.Errorf("objectSid too short: %d bytes", len(b))
	}

	revision := b[0]
	subCount := int(b[1])

	// Identifier authority is a 6-byte big-endian value. Pad to 8 bytes so we
	// can decode it as a uint64.
	authority := binary.BigEndian.Uint64(append([]byte{0, 0}, b[2:8]...))

	if expected := 8 + subCount*4; len(b) < expected {
		return "", fmt.Errorf("objectSid truncated: have %d bytes, need %d for %d sub-authorities", len(b), expected, subCount)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", revision, authority)
	for i := 0; i < subCount; i++ {
		off := 8 + i*4
		sub := binary.LittleEndian.Uint32(b[off : off+4])
		fmt.Fprintf(&sb, "-%d", sub)
	}

	return sb.String(), nil
}
