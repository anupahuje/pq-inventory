package ike

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Wire constants. Numbers are from RFC 7296 section 3 and the IANA "IKEv2
// Parameters" registry (checked 2026-12-03, registry dated 2026-11-13).
const (
	headerLen = 28 // RFC 7296 3.1

	ikeVersion2    = 0x20 // major 2, minor 0
	exchangeSAInit = 34   // IKE_SA_INIT, RFC 7296 3.1
	flagInitiator  = 0x08
	flagResponse   = 0x20

	// Payload types, RFC 7296 3.2.
	payloadNone   = 0
	payloadSA     = 33
	payloadKE     = 34
	payloadNonce  = 40
	payloadNotify = 41
	payloadVendor = 43

	// Transform types, RFC 7296 3.3.2. Types 6-12 are the additional key
	// exchanges ADDKE1-ADDKE7 of RFC 9370 section 4.1.
	transformENCR   = 1
	transformPRF    = 2
	transformINTEG  = 3
	transformKE     = 4
	transformADDKE1 = 6

	protoIKE = 1 // RFC 7296 3.3.1

	// Transform IDs (IANA).
	encrAESCBC       = 12
	encrAESGCM16     = 20
	prfHMACSHA1      = 2
	prfHMACSHA2256   = 5
	prfHMACSHA2384   = 6
	prfHMACSHA2512   = 7
	integHMACSHA196  = 2
	integSHA2256128  = 12
	integSHA2384192  = 13
	integSHA2512256  = 14
	attrKeyLengthTV  = 0x800e // attribute 14 in TV format, RFC 7296 3.3.5
	maxDatagram      = 65535
	nonESPMarkerLen  = 4 // RFC 3948 2.2: four zero octets before IKE on port 4500
	minNotifyBodyLen = 4
)

// Notify message types, RFC 7296 3.10.1, RFC 7383 (fragmentation) and
// RFC 9242 (IKE_INTERMEDIATE, required by RFC 9370).
const (
	notifyInvalidMajorVersion  = 5
	notifyInvalidSyntax        = 7
	notifyNoProposalChosen     = 14
	notifyInvalidKEPayload     = 17
	notifyNATDetectionSourceIP = 16388
	notifyNATDetectionDestIP   = 16389
	notifyCookie               = 16390
	notifyFragmentationSupport = 16430
	notifyIntermediateSupport  = 16438
)

var errShort = errors.New("ike: truncated message")

// payload is one generic payload: its type and its body without the 4-octet
// generic header.
type payload struct {
	Type uint8
	Body []byte
}

// message is a decoded IKE message. Only unencrypted payloads are supported,
// which is all IKE_SA_INIT ever carries.
type message struct {
	SPIi, SPIr [8]byte
	Version    uint8
	Exchange   uint8
	Flags      uint8
	MsgID      uint32
	Payloads   []payload
}

// transform is one transform of a proposal. KeyLen is 0 when absent.
type transform struct {
	Type   uint8
	ID     uint16
	KeyLen uint16
}

// proposal is one proposal substructure of an SA payload.
type proposal struct {
	Num        uint8
	Protocol   uint8
	SPI        []byte
	Transforms []transform
}

// notify is a decoded Notify payload.
type notify struct {
	Protocol uint8
	Type     uint16
	SPI      []byte
	Data     []byte
}

// marshal encodes the message (RFC 7296 3.1, 3.2).
func (m *message) marshal() []byte {
	n := headerLen
	for _, p := range m.Payloads {
		n += 4 + len(p.Body)
	}
	b := make([]byte, headerLen, n)
	copy(b[0:8], m.SPIi[:])
	copy(b[8:16], m.SPIr[:])
	if len(m.Payloads) > 0 {
		b[16] = m.Payloads[0].Type
	}
	b[17] = m.Version
	b[18] = m.Exchange
	b[19] = m.Flags
	binary.BigEndian.PutUint32(b[20:24], m.MsgID)
	binary.BigEndian.PutUint32(b[24:28], uint32(n))
	for i, p := range m.Payloads {
		next := uint8(payloadNone)
		if i+1 < len(m.Payloads) {
			next = m.Payloads[i+1].Type
		}
		b = append(b, next, 0, 0, 0)
		binary.BigEndian.PutUint16(b[len(b)-2:], uint16(4+len(p.Body)))
		b = append(b, p.Body...)
	}
	return b
}

// parseMessage decodes an IKE message. It never panics on malformed input.
func parseMessage(b []byte) (*message, error) {
	if len(b) < headerLen {
		return nil, errShort
	}
	m := &message{Version: b[17], Exchange: b[18], Flags: b[19], MsgID: binary.BigEndian.Uint32(b[20:24])}
	copy(m.SPIi[:], b[0:8])
	copy(m.SPIr[:], b[8:16])
	total := int(binary.BigEndian.Uint32(b[24:28]))
	if total < headerLen || total > len(b) {
		return nil, fmt.Errorf("ike: header length %d does not fit datagram of %d", total, len(b))
	}
	// Payload chaining is only defined for IKEv2. For other major versions
	// the caller looks at the header alone.
	if m.Version>>4 != 2 {
		return m, nil
	}
	next := b[16]
	rest := b[headerLen:total]
	for next != payloadNone {
		if len(rest) < 4 {
			return nil, errShort
		}
		l := int(binary.BigEndian.Uint16(rest[2:4]))
		if l < 4 || l > len(rest) {
			return nil, fmt.Errorf("ike: payload %d has bad length %d", next, l)
		}
		m.Payloads = append(m.Payloads, payload{Type: next, Body: rest[4:l]})
		next = rest[0]
		rest = rest[l:]
		if len(m.Payloads) > 64 {
			return nil, errors.New("ike: too many payloads")
		}
	}
	return m, nil
}

func (m *message) first(t uint8) ([]byte, bool) {
	for _, p := range m.Payloads {
		if p.Type == t {
			return p.Body, true
		}
	}
	return nil, false
}

// marshalSA encodes proposals as an SA payload body (RFC 7296 3.3).
func marshalSA(props []proposal) []byte {
	var out []byte
	for i, p := range props {
		var tb []byte
		for j, t := range p.Transforms {
			l := 8
			if t.KeyLen > 0 {
				l += 4
			}
			last := uint8(3) // more transforms follow
			if j == len(p.Transforms)-1 {
				last = 0
			}
			tb = append(tb, last, 0, byte(l>>8), byte(l), t.Type, 0, byte(t.ID>>8), byte(t.ID))
			if t.KeyLen > 0 {
				tb = append(tb, byte(attrKeyLengthTV>>8), byte(attrKeyLengthTV&0xff), byte(t.KeyLen>>8), byte(t.KeyLen))
			}
		}
		l := 8 + len(p.SPI) + len(tb)
		last := uint8(2) // more proposals follow
		if i == len(props)-1 {
			last = 0
		}
		out = append(out, last, 0, byte(l>>8), byte(l), p.Num, p.Protocol, byte(len(p.SPI)), byte(len(p.Transforms)))
		out = append(out, p.SPI...)
		out = append(out, tb...)
	}
	return out
}

// parseSA decodes an SA payload body.
func parseSA(b []byte) ([]proposal, error) {
	var props []proposal
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, errShort
		}
		l := int(binary.BigEndian.Uint16(b[2:4]))
		spiLen, nT := int(b[6]), int(b[7])
		if l < 8+spiLen || l > len(b) {
			return nil, fmt.Errorf("ike: proposal has bad length %d", l)
		}
		p := proposal{Num: b[4], Protocol: b[5], SPI: b[8 : 8+spiLen]}
		tb := b[8+spiLen : l]
		for i := 0; i < nT; i++ {
			if len(tb) < 8 {
				return nil, errShort
			}
			tl := int(binary.BigEndian.Uint16(tb[2:4]))
			if tl < 8 || tl > len(tb) {
				return nil, fmt.Errorf("ike: transform has bad length %d", tl)
			}
			t := transform{Type: tb[4], ID: binary.BigEndian.Uint16(tb[6:8])}
			for attrs := tb[8:tl]; len(attrs) >= 4; {
				at := binary.BigEndian.Uint16(attrs[0:2])
				if at&0x8000 != 0 { // TV format
					if at == attrKeyLengthTV {
						t.KeyLen = binary.BigEndian.Uint16(attrs[2:4])
					}
					attrs = attrs[4:]
					continue
				}
				al := int(binary.BigEndian.Uint16(attrs[2:4])) // TLV format
				if 4+al > len(attrs) {
					return nil, errShort
				}
				attrs = attrs[4+al:]
			}
			p.Transforms = append(p.Transforms, t)
			tb = tb[tl:]
		}
		props = append(props, p)
		last := b[0]
		b = b[l:]
		if last == 0 {
			break
		}
	}
	return props, nil
}

// marshalKE encodes a Key Exchange payload body (RFC 7296 3.4).
func marshalKE(group uint16, data []byte) []byte {
	b := make([]byte, 4, 4+len(data))
	binary.BigEndian.PutUint16(b, group)
	return append(b, data...)
}

func parseKE(b []byte) (group uint16, data []byte, err error) {
	if len(b) < 4 {
		return 0, nil, errShort
	}
	return binary.BigEndian.Uint16(b), b[4:], nil
}

// marshalNotify encodes a Notify payload body with no SPI (RFC 7296 3.10).
// IKE_SA_INIT notifications use protocol ID 0.
func marshalNotify(typ uint16, data []byte) []byte {
	b := make([]byte, minNotifyBodyLen, minNotifyBodyLen+len(data))
	binary.BigEndian.PutUint16(b[2:], typ)
	return append(b, data...)
}

func parseNotify(b []byte) (notify, error) {
	if len(b) < minNotifyBodyLen {
		return notify{}, errShort
	}
	spiLen := int(b[1])
	if minNotifyBodyLen+spiLen > len(b) {
		return notify{}, errShort
	}
	return notify{
		Protocol: b[0], Type: binary.BigEndian.Uint16(b[2:4]),
		SPI: b[4 : 4+spiLen], Data: b[4+spiLen:],
	}, nil
}

// notifies returns every well-formed Notify payload of the message.
func (m *message) notifies() []notify {
	var out []notify
	for _, p := range m.Payloads {
		if p.Type != payloadNotify {
			continue
		}
		if n, err := parseNotify(p.Body); err == nil {
			out = append(out, n)
		}
	}
	return out
}
