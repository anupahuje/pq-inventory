package ike

import (
	"bytes"
	"encoding/hex"
	"strings"
)

// knownVendorIDs maps Vendor ID payload prefixes to product hints.
//
// Verified entries only:
//   - strongSwan: MD5("strongSwan"), recomputed locally; also in strongSwan's
//     vendor ID list and the ike-scan ike-vendor-ids file.
//   - Microsoft: MD5("MS NT5 ISAKMPOAKLEY") followed by a 4-octet version,
//     recomputed locally; documented in MS-IKEE.
//   - Check Point, FortiGate, Juniper NetScreen (ScreenOS), Cisco Unity and
//     Cisco VPN 3000: observed values from the ike-scan ike-vendor-ids file
//     (github.com/royhills/ike-scan). These date from IKEv1 products.
//
// Cisco IOS/ASA IKEv2 send plain ASCII vendor IDs ("CISCO-DELETE-REASON",
// "FLEXVPN-SUPPORTED", ...), handled in vendorName. No Palo Alto Networks
// vendor ID could be verified, so none is listed: an unknown ID is reported
// as hex.
var knownVendorIDs = []struct {
	prefix string
	name   string
}{
	{"882fe56d6fd20dbc2251613b2ebe5beb", "strongSwan"},
	{"1e2b516905991c7d7c96fcbfb587e461", "Microsoft Windows"},
	{"f4ed19e0c114eb516faaac0ee37daf2807b4381f", "Check Point"},
	{"1d6e178f6c2c0be284985465450fe9d4", "Fortinet FortiGate"},
	{"12f5f28c457168a9702d9fe274cc", "Cisco (Unity)"},
	{"1f07f70eaa6514d3b0fa96542a", "Cisco VPN 3000"},
	{"299ee8289f40a8973bc78687e2e7226b532c3b76", "Juniper NetScreen"},
	{"166f932d55eb64d8e4df4fd37e2313f0d0fd8451", "Juniper NetScreen"},
	{"a35bfd05ca1ac0b3d2f24e9e82bfcbff9c9e52b5", "Juniper NetScreen"},
}

// vendorName returns a product hint for a Vendor ID payload and whether it
// was recognized. Unrecognized printable IDs are returned as text, others
// as hex. The result never contains control characters.
func vendorName(id []byte) (string, bool) {
	h := hex.EncodeToString(id)
	for _, v := range knownVendorIDs {
		if strings.HasPrefix(h, v.prefix) {
			return v.name, true
		}
	}
	if s, ok := printable(id); ok {
		up := strings.ToUpper(s)
		switch {
		case strings.Contains(up, "CISCO"), strings.HasPrefix(up, "FLEXVPN"):
			return "Cisco", true
		case strings.Contains(up, "STRONGSWAN"):
			return "strongSwan", true
		case strings.Contains(up, "FORTI"):
			return "Fortinet", true
		case strings.Contains(up, "PALO ALTO"), strings.Contains(up, "PAN-OS"):
			return "Palo Alto Networks", true
		case strings.Contains(up, "JUNIPER"), strings.Contains(up, "JUNOS"):
			return "Juniper", true
		case strings.Contains(up, "CHECK POINT"), strings.Contains(up, "CHECKPOINT"):
			return "Check Point", true
		}
		return "text:" + strings.ReplaceAll(s, ",", " "), false
	}
	if len(h) > 64 {
		h = h[:64] + "..."
	}
	return "hex:" + h, false
}

func printable(b []byte) (string, bool) {
	b = bytes.TrimRight(b, "\x00")
	if len(b) < 4 || len(b) > 64 {
		return "", false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return "", false
		}
	}
	return string(b), true
}
