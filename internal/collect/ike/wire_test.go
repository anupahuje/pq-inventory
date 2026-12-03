package ike

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

func TestMessageRoundTrip(t *testing.T) {
	props := []proposal{
		{Num: 1, Protocol: protoIKE, Transforms: []transform{
			{Type: transformENCR, ID: encrAESGCM16, KeyLen: 256},
			{Type: transformPRF, ID: prfHMACSHA2256},
			{Type: transformKE, ID: 20},
			{Type: transformADDKE1, ID: 36},
		}},
		{Num: 2, Protocol: protoIKE, SPI: []byte{}, Transforms: []transform{
			{Type: transformENCR, ID: encrAESCBC, KeyLen: 256},
			{Type: transformINTEG, ID: integSHA2256128},
			{Type: transformPRF, ID: prfHMACSHA2256},
			{Type: transformKE, ID: 20},
		}},
	}
	in := &message{Version: ikeVersion2, Exchange: exchangeSAInit, Flags: flagInitiator, MsgID: 0}
	copy(in.SPIi[:], "initiatr")
	in.Payloads = []payload{
		{payloadSA, marshalSA(props)},
		{payloadKE, marshalKE(20, bytes.Repeat([]byte{7}, 96))},
		{payloadNonce, bytes.Repeat([]byte{9}, 32)},
		{payloadNotify, marshalNotify(notifyCookie, []byte("c"))},
		{payloadVendor, []byte("vendor")},
	}
	raw := in.marshal()
	if int(binary.BigEndian.Uint32(raw[24:28])) != len(raw) {
		t.Fatal("header length field is wrong")
	}
	out, err := parseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if out.SPIi != in.SPIi || out.Version != in.Version || out.Exchange != in.Exchange || out.Flags != in.Flags || len(out.Payloads) != len(in.Payloads) {
		t.Fatalf("header mismatch: %+v", out)
	}
	for i := range in.Payloads {
		if out.Payloads[i].Type != in.Payloads[i].Type || !bytes.Equal(out.Payloads[i].Body, in.Payloads[i].Body) {
			t.Errorf("payload %d differs", i)
		}
	}
	got, err := parseSA(out.Payloads[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	for i := range props {
		if got[i].Num != props[i].Num || !reflect.DeepEqual(got[i].Transforms, props[i].Transforms) {
			t.Errorf("proposal %d: got %+v want %+v", i, got[i], props[i])
		}
	}
	g, data, err := parseKE(out.Payloads[1].Body)
	if err != nil || g != 20 || len(data) != 96 {
		t.Errorf("KE: %d %d %v", g, len(data), err)
	}
	n, err := parseNotify(out.Payloads[3].Body)
	if err != nil || n.Type != notifyCookie || string(n.Data) != "c" {
		t.Errorf("notify: %+v %v", n, err)
	}
}

// A hand-assembled message checks the encoder against RFC 7296 3.1-3.4
// byte for byte, not only against the decoder.
func TestEncodeKnownBytes(t *testing.T) {
	m := &message{Version: ikeVersion2, Exchange: exchangeSAInit, Flags: flagInitiator}
	copy(m.SPIi[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	m.Payloads = []payload{
		{payloadSA, marshalSA([]proposal{{Num: 1, Protocol: protoIKE, Transforms: []transform{
			{Type: transformENCR, ID: encrAESGCM16, KeyLen: 256},
			{Type: transformKE, ID: 31},
		}}})},
		{payloadKE, marshalKE(31, []byte{0xaa, 0xbb})},
		{payloadNotify, marshalNotify(notifyNoProposalChosen, nil)},
	}
	want := "0102030405060708" + "0000000000000000" + // SPIs
		"21" + "20" + "22" + "08" + "00000000" + "0000004e" + // next=SA, v2.0, IKE_SA_INIT, I, id 0, length 78
		"22" + "00" + "0020" + // SA payload header, next=KE, length 32
		"00" + "00" + "001c" + "01" + "01" + "00" + "02" + // last proposal, len 28, #1, IKE, SPI 0, 2 transforms
		"03" + "00" + "000c" + "01" + "00" + "0014" + "800e0100" + // ENCR AES-GCM-16, key length 256
		"00" + "00" + "0008" + "04" + "00" + "001f" + // KE curve25519, last
		"29" + "00" + "000a" + "001f" + "0000" + "aabb" + // KE payload, next=Notify
		"00" + "00" + "0008" + "00" + "00" + "000e" // Notify NO_PROPOSAL_CHOSEN
	if got := hex.EncodeToString(m.marshal()); got != want {
		t.Fatalf("encoding differs\n got %s\nwant %s", got, want)
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	g, _ := LookupGroup(14)
	ke, _ := keyExchangeData(g)
	var spi [8]byte
	good := buildInit(spi, make([]byte, 32), g, ke, nil, []byte("cookie"), make([]byte, 20), make([]byte, 20))
	if _, err := parseMessage(good); err != nil {
		t.Fatal(err)
	}
	// Every truncation and a batch of random corruptions must return
	// cleanly (an error or a message), never panic.
	for i := 0; i < len(good); i++ {
		if m, err := parseMessage(good[:i]); err == nil && m != nil {
			t.Fatalf("truncation at %d parsed", i)
		}
	}
	for i := 0; i < 3000; i++ {
		b := bytes.Clone(good)
		var r [3]byte
		rand.Read(r[:])
		b[(int(r[0])<<8|int(r[1]))%len(b)] = r[2]
		if m, err := parseMessage(b); err == nil {
			for _, p := range m.Payloads {
				switch p.Type {
				case payloadSA:
					parseSA(p.Body)
				case payloadKE:
					parseKE(p.Body)
				case payloadNotify:
					parseNotify(p.Body)
				}
			}
		}
	}
	for _, b := range [][]byte{nil, {0}, {0, 0, 0, 0, 0, 0, 0}, {2, 0, 0, 4}, {0, 0, 0, 8, 1, 1, 9, 0}, {0, 0, 0, 8, 1, 1, 0, 3}} {
		parseSA(b)
		parseNotify(b)
		parseKE(b)
	}
}

func TestBuildInitOffersOneGroup(t *testing.T) {
	base, _ := LookupGroup(20)
	kem, _ := LookupGroup(37)
	ke, _ := keyExchangeData(base)
	var spi [8]byte
	raw := buildInit(spi, make([]byte, 32), base, ke, &kem, nil, make([]byte, 20), make([]byte, 20))
	m, err := parseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	sa, _ := m.first(payloadSA)
	props, err := parseSA(sa)
	if err != nil || len(props) != 2 {
		t.Fatalf("proposals: %d %v", len(props), err)
	}
	for _, p := range props {
		aead, integ := false, false
		for _, tr := range p.Transforms {
			switch {
			case tr.Type == transformKE && tr.ID != 20:
				t.Errorf("proposal %d offers group %d", p.Num, tr.ID)
			case tr.Type == transformADDKE1 && tr.ID != 37:
				t.Errorf("proposal %d offers ADDKE1 %d", p.Num, tr.ID)
			case tr.Type == transformENCR && tr.ID == encrAESGCM16:
				aead = true
			case tr.Type == transformINTEG:
				integ = true
			case tr.Type > transformADDKE1:
				t.Errorf("unexpected transform type %d", tr.Type)
			}
		}
		if aead == integ { // RFC 7296 3.3: AEAD proposals carry no integrity transform
			t.Errorf("proposal %d mixes AEAD and integrity transforms", p.Num)
		}
	}
	if _, ok := findNotify(m.notifies(), notifyIntermediateSupport); !ok {
		t.Error("ADDKE request needs INTERMEDIATE_EXCHANGE_SUPPORTED")
	}
}

func TestGroupTable(t *testing.T) {
	want := map[uint16]struct {
		alg   string
		keLen int
	}{
		1: {"DH-768", 96}, 2: {"DH-1024", 128}, 5: {"DH-1536", 192}, 14: {"DH-2048", 256},
		15: {"DH-3072", 384}, 16: {"DH-4096", 512}, 17: {"DH-6144", 768}, 18: {"DH-8192", 1024},
		19: {"ECDH-P256", 64}, 20: {"ECDH-P384", 96}, 21: {"ECDH-P521", 132},
		22: {"DH-1024-160", 128}, 23: {"DH-2048-224", 256}, 24: {"DH-2048-256", 256},
		31: {"X25519", 32}, 32: {"X448", 56},
		35: {"ML-KEM-512", 800}, 36: {"ML-KEM-768", 1184}, 37: {"ML-KEM-1024", 1568},
	}
	if len(groups) != len(want) {
		t.Fatalf("group table has %d entries, want %d", len(groups), len(want))
	}
	for id, w := range want {
		g, ok := LookupGroup(id)
		if !ok {
			t.Fatalf("group %d missing", id)
		}
		if g.Algorithm != w.alg {
			t.Errorf("group %d: algorithm %q want %q", id, g.Algorithm, w.alg)
		}
		ke, err := keyExchangeData(g)
		if err != nil || len(ke) != w.keLen {
			t.Errorf("group %d: KE length %d want %d (%v)", id, len(ke), w.keLen, err)
		}
		if g.kind == kindMODP {
			if g.Bits != w.keLen*8 {
				t.Errorf("group %d: bits %d", id, g.Bits)
			}
			if ke[0]&0x80 != 0 {
				t.Errorf("group %d: public value may exceed the modulus", id)
			}
			if asset.Family(g.Algorithm) != "DH" {
				t.Errorf("group %d: family %q", id, asset.Family(g.Algorithm))
			}
		}
		if dep := g.Deprecated != ""; dep != (id == 1 || id == 2 || id == 5 || id == 22 || id == 23 || id == 24) {
			t.Errorf("group %d: deprecated = %v", id, dep)
		}
	}
	for _, id := range DefaultGroups {
		if _, ok := LookupGroup(id); !ok {
			t.Errorf("default group %d not in table", id)
		}
	}
}

// ML-KEM keys must pass the FIPS 203 modulus check: all coefficients < 3329.
func TestMLKEMKeyIsWellFormed(t *testing.T) {
	for _, k := range []int{2, 3, 4} {
		b, err := mlkemEncapsulationKey(k)
		if err != nil || len(b) != 384*k+32 {
			t.Fatalf("k=%d: len %d err %v", k, len(b), err)
		}
		for i := 0; i < 384*k; i += 3 {
			a := uint16(b[i]) | uint16(b[i+1]&0x0f)<<8
			c := uint16(b[i+1]>>4) | uint16(b[i+2])<<4
			if a >= 3329 || c >= 3329 {
				t.Fatalf("k=%d: coefficient out of range at %d", k, i)
			}
		}
	}
}
