package llmnr

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestParsePTRResponse_RawUDP(t *testing.T) {
	// Literal DNS datagram, independent of dns.Msg.Pack: one PTR question and
	// a compressed owner name pointing to byte 12, with host.local. as its answer.
	fixture, err := hex.DecodeString("1234840000010001000000000161056c6f63616c00000c0001c00c000c000100000078000c04686f7374056c6f63616c00")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		id   uint16
	}{
		{"NonzeroID", 0x1234},
		{"ZeroID", 0},
		// A DNS ID is not a framing discriminator, even when it equals n-2.
		{"IDMatchesFramedLength", uint16(len(fixture) - 2)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := bytes.Clone(fixture)
			binary.BigEndian.PutUint16(raw, tt.id)
			before := bytes.Clone(raw)
			if got := NewDiscovery().parsePTRResponse(raw); got != "host.local" {
				t.Fatalf("raw UDP PTR hostname = %q, want host.local", got)
			}
			if !bytes.Equal(raw, before) {
				t.Fatal("parser modified the caller's datagram")
			}
		})
	}
}
