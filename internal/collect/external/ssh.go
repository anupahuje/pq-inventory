package external

import (
	"bufio"
	"context"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// KexInit holds the algorithm lists a server advertises in SSH_MSG_KEXINIT.
type KexInit struct {
	Banner       string
	Kex          []string
	HostKeyAlgos []string
	CiphersC2S   []string
	MACsC2S      []string
}

// openSSHClientKex is the KEX preference order of a current OpenSSH client
// (10.x). The first one the server also supports is what such a client
// negotiates.
var openSSHClientKex = []string{
	"mlkem768x25519-sha256",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
	"curve25519-sha256",
	"curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256",
	"ecdh-sha2-nistp384",
	"ecdh-sha2-nistp521",
	"diffie-hellman-group-exchange-sha256",
	"diffie-hellman-group16-sha512",
	"diffie-hellman-group18-sha512",
	"diffie-hellman-group14-sha256",
}

var pqSSHKex = map[string]bool{
	"mlkem768x25519-sha256":              true,
	"sntrup761x25519-sha512":             true,
	"sntrup761x25519-sha512@openssh.com": true,
	"mlkem1024nistp384-sha384":           true,
	"mlkem768nistp256-sha256":            true,
}

// readKexInit connects, exchanges version banners and reads the server's
// KEXINIT. It sends only a version banner and closes: no key exchange, no
// authentication.
func readKexInit(ctx context.Context, addr string, timeout time.Duration) (*KexInit, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, "SSH-2.0-pq-inventory\r\n"); err != nil {
		return nil, err
	}
	return parseKexInitStream(bufio.NewReader(conn))
}

// parseKexInitStream reads the banner line(s) and the first binary packet.
func parseKexInitStream(r *bufio.Reader) (*KexInit, error) {
	var banner string
	for i := 0; i < 20; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "SSH-") {
			banner = strings.TrimSpace(line)
			break
		}
	}
	if banner == "" {
		return nil, errors.New("no SSH banner")
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	if plen < 2 || plen > 256*1024 {
		return nil, fmt.Errorf("bad packet length %d", plen)
	}
	rest := make([]byte, plen-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	pad := int(hdr[4])
	if pad > len(rest) {
		return nil, errors.New("bad padding")
	}
	ki, err := ParseKexInitPayload(rest[:len(rest)-pad])
	if err != nil {
		return nil, err
	}
	ki.Banner = banner
	return ki, nil
}

// ParseKexInitPayload parses an SSH_MSG_KEXINIT payload (RFC 4253 7.1).
func ParseKexInitPayload(p []byte) (*KexInit, error) {
	if len(p) < 17 || p[0] != 20 {
		return nil, errors.New("not a KEXINIT packet")
	}
	p = p[17:] // message type + 16-byte cookie
	lists := make([][]string, 0, 10)
	for i := 0; i < 10; i++ {
		if len(p) < 4 {
			return nil, errors.New("truncated KEXINIT")
		}
		n := binary.BigEndian.Uint32(p[:4])
		if uint32(len(p)-4) < n {
			return nil, errors.New("truncated name-list")
		}
		s := string(p[4 : 4+n])
		p = p[4+n:]
		if s == "" {
			lists = append(lists, nil)
		} else {
			lists = append(lists, strings.Split(s, ","))
		}
	}
	return &KexInit{Kex: lists[0], HostKeyAlgos: lists[1], CiphersC2S: lists[2], MACsC2S: lists[4]}, nil
}

// errGotKey aborts the handshake once the host key has been seen, before any
// authentication attempt.
var errGotKey = errors.New("host key captured")

// fetchHostKey completes key exchange with the given host key algorithm and
// returns the server's public host key. It aborts before authentication.
func fetchHostKey(ctx context.Context, addr, algo string, timeout time.Duration) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "pq-inventory",
		HostKeyAlgorithms: []string{algo},
		Timeout:           timeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return errGotKey
		},
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
	if got != nil {
		return got, nil
	}
	if err == nil {
		err = errors.New("no host key")
	}
	return nil, err
}

// sshKeyAlgorithm names an SSH public key.
func sshKeyAlgorithm(k ssh.PublicKey) (string, int) {
	if ck, ok := k.(ssh.CryptoPublicKey); ok {
		alg, bits := asset.FromPublicKey(ck.CryptoPublicKey())
		if alg != "unknown" {
			return alg, bits
		}
		if pk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok {
			return asset.RSA(pk.N.BitLen()), pk.N.BitLen()
		}
	}
	return asset.Normalize(k.Type(), 0), 0
}

// hostKeyProbe maps each advertised host key algorithm to one probe per key.
// rsa-sha2-256/512 and ssh-rsa share one RSA key.
func hostKeyProbes(advertised []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range advertised {
		key := a
		switch a {
		case "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa":
			key = "rsa"
		}
		if strings.Contains(a, "-cert-v01@openssh.com") {
			continue // certificates wrap the same host keys
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, a)
		}
	}
	return out
}

func (s *Scanner) scanSSH(ctx context.Context, host, port string, exp asset.Exposure, emit func(asset.CryptoAsset)) error {
	addr := net.JoinHostPort(host, port)
	ki, err := readKexInit(ctx, addr, s.Timeout)
	if err != nil {
		return err
	}
	all := strings.Join(ki.Kex, ",")
	product := strings.TrimPrefix(ki.Banner, "SSH-2.0-")
	var negotiated, fallback string
	for _, k := range openSSHClientKex {
		if contains(ki.Kex, k) {
			if negotiated == "" {
				negotiated = k
			}
			if !pqSSHKex[k] && fallback == "" {
				fallback = k
			}
		}
	}
	var pqOffered []string
	for _, k := range ki.Kex {
		if pqSSHKex[k] {
			pqOffered = append(pqOffered, k)
		}
	}
	if negotiated == "" && len(ki.Kex) > 0 {
		negotiated = ki.Kex[0]
	}
	if negotiated != "" {
		a := asset.CryptoAsset{
			Source: asset.SourceExternal, Location: "ssh://" + addr, Usage: asset.UsageKeyExchange,
			Algorithm: asset.Normalize(negotiated, 0), Exposure: exp, Confidence: asset.ConfidenceHigh, Product: product,
			Evidence: asset.Evidence{Observed: fmt.Sprintf("%s. A current OpenSSH client would negotiate %s. Server offers: %s.", ki.Banner, negotiated, all)},
			Attributes: map[string]string{"role": "negotiated", "kex_offered": all, "banner": ki.Banner,
				"pq_supported": fmt.Sprint(len(pqOffered) > 0)},
		}
		a.Finalize()
		emit(a)
	}
	if len(pqOffered) > 0 && fallback != "" {
		a := asset.CryptoAsset{
			Source: asset.SourceExternal, Location: "ssh://" + addr, Usage: asset.UsageKeyExchange,
			Algorithm: asset.Normalize(fallback, 0), Exposure: exp, Confidence: asset.ConfidenceHigh, Product: product,
			Evidence:   asset.Evidence{Observed: fmt.Sprintf("Clients without post-quantum KEX still negotiate classical %s.", fallback)},
			Attributes: map[string]string{"role": "classical-fallback", "kex_offered": all},
		}
		a.Finalize()
		emit(a)
	}

	for _, algo := range hostKeyProbes(ki.HostKeyAlgos) {
		key, err := fetchHostKey(ctx, addr, algo, s.Timeout)
		alg, bits := asset.Normalize(algo, 0), 0
		fp := ""
		conf := asset.ConfidenceMedium
		observed := fmt.Sprintf("Server advertises host key algorithm %s.", algo)
		if err == nil {
			alg, bits = sshKeyAlgorithm(key)
			fp = ssh.FingerprintSHA256(key)
			conf = asset.ConfidenceHigh
			observed = fmt.Sprintf("Host key %s (%s).", key.Type(), fp)
		}
		a := asset.CryptoAsset{
			Source: asset.SourceExternal, Location: "ssh://" + addr, Usage: asset.UsageHostKey,
			Algorithm: alg, KeyBits: bits, Exposure: exp, Confidence: conf, Fingerprint: fp, Product: product,
			Evidence:   asset.Evidence{Observed: observed},
			Attributes: map[string]string{"host_key_algorithm": algo},
		}
		a.Finalize()
		emit(a)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
