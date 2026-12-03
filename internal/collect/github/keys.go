package github

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// sshKeyAlgorithm names an authorized_keys line. ok is false when the line
// does not parse.
func sshKeyAlgorithm(line string) (pub ssh.PublicKey, alg string, bits int, ok bool) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, "", 0, false
	}
	if ck, isCrypto := pub.(ssh.CryptoPublicKey); isCrypto {
		alg, bits = asset.FromPublicKey(ck.CryptoPublicKey())
	}
	if alg == "" || alg == "unknown" {
		// Security-key types (sk-ssh-ed25519@openssh.com, sk-ecdsa-sha2-nistp256@openssh.com)
		// and anything newer: fall back to the wire type name.
		t := strings.TrimPrefix(pub.Type(), "sk-")
		t = strings.TrimSuffix(t, "@openssh.com")
		alg = asset.Normalize(t, 0)
		if alg == asset.Ed25519 || alg == asset.ECDSAP256 {
			bits = 256
		}
	}
	return pub, alg, bits, true
}

type deployKey struct {
	ID        int64   `json:"id"`
	Key       string  `json:"key"`
	Title     string  `json:"title"`
	ReadOnly  bool    `json:"read_only"`
	Verified  *bool   `json:"verified"`
	CreatedAt string  `json:"created_at"`
	LastUsed  *string `json:"last_used"`
	Enabled   *bool   `json:"enabled"`
}

// deployKeys emits one asset per deploy key. denied is true when the token
// cannot read the keys (403/404: needs admin on the repository).
func (s *scanner) deployKeys(ctx context.Context, r repo) (denied bool, err error) {
	path := "/repos/" + esc(r.owner()) + "/" + esc(r.Name) + "/keys"
	var keys []deployKey
	err = paginate(ctx, s.c, path, func(page []deployKey) bool {
		keys = append(keys, page...)
		return true
	})
	if err != nil {
		if st := statusOf(err); !isRateLimited(err) && (st == http.StatusForbidden || st == http.StatusNotFound) {
			return true, nil
		}
		return false, err
	}
	for _, k := range keys {
		attrs := map[string]string{
			"repo":      r.full(),
			"purpose":   "deploy-key",
			"title":     k.Title,
			"read_only": strconv.FormatBool(k.ReadOnly),
		}
		if k.CreatedAt != "" {
			attrs["created_at"] = k.CreatedAt
		}
		if k.LastUsed != nil && *k.LastUsed != "" {
			attrs["last_used"] = *k.LastUsed
		}
		if k.Enabled != nil {
			attrs["enabled"] = strconv.FormatBool(*k.Enabled)
		}
		if r.Archived {
			attrs["archived"] = "true"
		}
		a := asset.CryptoAsset{
			Location:   fmt.Sprintf("github:%s/deploy-keys/%d", r.full(), k.ID),
			Usage:      asset.UsageSignature,
			Exposure:   asset.ExposureInternet,
			Confidence: asset.ConfidenceHigh,
			Attributes: attrs,
		}
		pub, alg, bits, ok := sshKeyAlgorithm(k.Key)
		if !ok {
			a.Algorithm, a.Confidence = "unknown", asset.ConfidenceLow
			a.Evidence.Observed = "deploy key listed by the GitHub API; key text did not parse"
		} else {
			a.Algorithm, a.KeyBits = alg, bits
			a.Fingerprint = ssh.FingerprintSHA256(pub)
			attrs["ssh_key_type"] = pub.Type()
			a.Evidence.Observed = fmt.Sprintf("deploy key %q (%s) on %s via GET /repos/{owner}/{repo}/keys", k.Title, pub.Type(), r.full())
		}
		s.emit(a)
	}
	return false, nil
}

type member struct {
	Login string `json:"login"`
}

type sshSigningKey struct {
	ID        int64  `json:"id"`
	Key       string `json:"key"`
	Title     string `json:"title"`
	CreatedAt string `json:"created_at"`
}

type gpgKey struct {
	ID           int64    `json:"id"`
	KeyID        string   `json:"key_id"`
	PublicKey    string   `json:"public_key"`
	CanSign      bool     `json:"can_sign"`
	CanCertify   bool     `json:"can_certify"`
	CreatedAt    string   `json:"created_at"`
	ExpiresAt    *string  `json:"expires_at"`
	Revoked      bool     `json:"revoked"`
	Subkeys      []gpgKey `json:"subkeys"`
	PrimaryKeyID *int64   `json:"primary_key_id"`
	// Emails are deliberately not decoded: the inventory never records them.
}

// scanMembers lists organization members and their public SSH signing and
// GPG keys (public endpoints; the members list needs read:org to include
// private members).
func (s *scanner) scanMembers(ctx context.Context) error {
	var logins []string
	truncated := false
	err := paginate(ctx, s.c, "/orgs/"+esc(s.org)+"/members", func(page []member) bool {
		for _, m := range page {
			if len(logins) >= maxMembers {
				truncated = true
				return false
			}
			if m.Login != "" {
				logins = append(logins, m.Login)
			}
		}
		return true
	})
	if err != nil {
		if stopping(err) {
			return err
		}
		s.note(s.target(), "signing-keys", "cannot list organization members: "+err.Error())
		return nil
	}
	if truncated {
		s.note(s.target(), "signing-keys", fmt.Sprintf("stopped after %d members", maxMembers))
	}
	for _, login := range logins {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.sshSigningKeys(ctx, login); err != nil {
			if stopping(err) {
				return err
			}
			s.note("github:user/"+login, "ssh-signing-keys", err.Error())
		}
		if err := s.gpgKeys(ctx, login); err != nil {
			if stopping(err) {
				return err
			}
			s.note("github:user/"+login, "gpg-keys", err.Error())
		}
		if s.deep {
			if err := s.sshAuthKeys(ctx, login); err != nil {
				if stopping(err) {
					return err
				}
				s.note("github:user/"+login, "ssh-keys", err.Error())
			}
		}
	}
	return nil
}

func (s *scanner) sshSigningKeys(ctx context.Context, login string) error {
	var keys []sshSigningKey
	err := paginate(ctx, s.c, "/users/"+esc(login)+"/ssh_signing_keys", func(page []sshSigningKey) bool {
		keys = append(keys, page...)
		return true
	})
	if err != nil {
		return err
	}
	for _, k := range keys {
		attrs := map[string]string{"user": login, "org": s.org, "purpose": "commit-signing", "key_format": "ssh"}
		if k.Title != "" {
			attrs["title"] = k.Title
		}
		if k.CreatedAt != "" {
			attrs["created_at"] = k.CreatedAt
		}
		a := asset.CryptoAsset{
			Location:   fmt.Sprintf("github:user/%s/ssh-signing/%d", login, k.ID),
			Usage:      asset.UsageCodeSigning,
			Exposure:   asset.ExposureInternet,
			Confidence: asset.ConfidenceHigh,
			Attributes: attrs,
		}
		pub, alg, bits, ok := sshKeyAlgorithm(k.Key)
		if !ok {
			a.Algorithm, a.Confidence = "unknown", asset.ConfidenceLow
			a.Evidence.Observed = "SSH signing key listed by the GitHub API; key text did not parse"
		} else {
			a.Algorithm, a.KeyBits = alg, bits
			a.Fingerprint = ssh.FingerprintSHA256(pub)
			attrs["ssh_key_type"] = pub.Type()
			a.Evidence.Observed = fmt.Sprintf("public SSH signing key (%s) of org member via GET /users/{user}/ssh_signing_keys", pub.Type())
		}
		s.emit(a)
	}
	return nil
}

type sshAuthKey struct {
	ID        int64   `json:"id"`
	Key       string  `json:"key"`
	CreatedAt string  `json:"created_at"`
	LastUsed  *string `json:"last_used"`
}

// sshAuthKeys emits a member's public SSH authentication keys (GET
// /users/{username}/keys, public data). These are the member's personal
// keys: they open every repository the member can reach, in this
// organization and elsewhere.
func (s *scanner) sshAuthKeys(ctx context.Context, login string) error {
	var keys []sshAuthKey
	err := paginate(ctx, s.c, "/users/"+esc(login)+"/keys", func(page []sshAuthKey) bool {
		keys = append(keys, page...)
		return true
	})
	if err != nil {
		return err
	}
	for _, k := range keys {
		attrs := map[string]string{"user": login, "org": s.org, "purpose": "user-ssh-key", "system_type": asset.SystemSSH}
		if k.CreatedAt != "" {
			attrs["created_at"] = k.CreatedAt
		}
		if k.LastUsed != nil && *k.LastUsed != "" {
			attrs["last_used"] = *k.LastUsed
		}
		a := asset.CryptoAsset{
			Location:   fmt.Sprintf("github:user/%s/ssh-keys/%d", login, k.ID),
			Usage:      asset.UsageSignature,
			Exposure:   asset.ExposureInternet,
			Confidence: asset.ConfidenceHigh,
			Owner:      "@" + login,
			Attributes: attrs,
		}
		pub, alg, bits, ok := sshKeyAlgorithm(k.Key)
		if !ok {
			a.Algorithm, a.Confidence = "unknown", asset.ConfidenceLow
			a.Evidence.Observed = "SSH authentication key listed by the GitHub API; key text did not parse"
		} else {
			a.Algorithm, a.KeyBits = alg, bits
			a.Fingerprint = ssh.FingerprintSHA256(pub)
			attrs["ssh_key_type"] = pub.Type()
			a.Evidence.Observed = fmt.Sprintf("public SSH authentication key (%s) of org member via GET /users/{username}/keys", pub.Type())
		}
		s.emit(a)
	}
	return nil
}

func (s *scanner) gpgKeys(ctx context.Context, login string) error {
	var keys []gpgKey
	err := paginate(ctx, s.c, "/users/"+esc(login)+"/gpg_keys", func(page []gpgKey) bool {
		keys = append(keys, page...)
		return true
	})
	if err != nil {
		return err
	}
	for _, k := range keys {
		base := fmt.Sprintf("github:user/%s/gpg/%s", login, keyRef(k))
		s.emitGPG(login, base, k, "primary")
		for _, sk := range k.Subkeys {
			if !sk.CanSign {
				continue // encryption-only subkeys do not sign commits
			}
			s.emitGPG(login, base+"/subkey/"+keyRef(sk), sk, "subkey")
		}
	}
	return nil
}

func keyRef(k gpgKey) string {
	if k.KeyID != "" {
		return k.KeyID
	}
	return strconv.FormatInt(k.ID, 10)
}

func (s *scanner) emitGPG(login, location string, k gpgKey, role string) {
	attrs := map[string]string{
		"user": login, "org": s.org, "purpose": "commit-signing", "key_format": "openpgp",
		"role": role, "can_sign": strconv.FormatBool(k.CanSign),
	}
	if k.KeyID != "" {
		attrs["key_id"] = k.KeyID
	}
	if k.CreatedAt != "" {
		attrs["created_at"] = k.CreatedAt
	}
	if k.ExpiresAt != nil && *k.ExpiresAt != "" {
		attrs["expires_at"] = *k.ExpiresAt
		if t, err := time.Parse(time.RFC3339, *k.ExpiresAt); err == nil && t.Before(s.now) {
			attrs["expired"] = "true"
		}
	}
	if k.Revoked {
		attrs["revoked"] = "true"
	}
	a := asset.CryptoAsset{
		Location:   location,
		Usage:      asset.UsageCodeSigning,
		Exposure:   asset.ExposureInternet,
		Confidence: asset.ConfidenceHigh,
		Attributes: attrs,
	}
	alg, bits, err := parseOpenPGPPublicKey(k.PublicKey)
	if err != nil {
		a.Algorithm, a.Confidence = "unknown", asset.ConfidenceLow
		attrs["parse_error"] = err.Error()
		a.Evidence.Observed = "GPG key listed by the GitHub API; algorithm not determined"
	} else {
		a.Algorithm, a.KeyBits = alg, bits
		a.Fingerprint = gpgFingerprint(k.PublicKey)
		a.Evidence.Observed = fmt.Sprintf("public GPG %s key of org member via GET /users/{user}/gpg_keys", role)
	}
	s.emit(a)
}
