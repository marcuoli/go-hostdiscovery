// Package dnswire adapts DNS messages to unframed UDP datagrams.
package dnswire

import "codeberg.org/miekg/dns"

// Pack returns the UDP payload, excluding the library's two-byte length prefix.
// The returned slice shares msg.Data and is valid until the message is changed.
func Pack(msg *dns.Msg) ([]byte, error) {
	if err := msg.Pack(); err != nil {
		return nil, err
	}
	return msg.Data[dns.MsgPrefixSize:], nil
}

// Unpack reads a raw UDP datagram without modifying it. The library always skips
// two prefix bytes, even on UDP; reserve them outside the payload. Unpack ignores
// their value. Never infer framing from the ID, which can equal a packet length.
func Unpack(packet []byte) (*dns.Msg, error) {
	msg := &dns.Msg{Data: make([]byte, dns.MsgPrefixSize+len(packet))}
	copy(msg.Data[dns.MsgPrefixSize:], packet)
	if err := msg.Unpack(); err != nil {
		return nil, err
	}
	return msg, nil
}
