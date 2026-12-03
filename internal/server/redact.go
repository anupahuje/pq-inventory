package server

import (
	"errors"
	"regexp"
	"sort"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

// Redaction happens before anything a connector returned is written to
// the database, a snapshot or the log. It is a second line of defence:
// connectors are already required not to return secrets.

var privateKeyPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`),
	regexp.MustCompile(`"private_key"\s*:\s*"[^"]*"`),
}

// redactor removes private key blocks and the connection's own secret
// values from text.
type redactor struct {
	needles []string
}

// redactorFor loads the secrets of a connection so their values can be
// removed from whatever its connector returns.
func (s *Server) redactorFor(connID string) redactor {
	var r redactor
	names, _ := s.secrets.Names(connID)
	for _, n := range names {
		v, err := s.secrets.Get(connID, n)
		if err != nil {
			continue
		}
		r.add(v)
	}
	sort.Slice(r.needles, func(i, j int) bool { return len(r.needles[i]) > len(r.needles[j]) })
	return r
}

func (r *redactor) add(v string) {
	v = strings.TrimSpace(v)
	if len(v) >= 6 {
		r.needles = append(r.needles, v)
	}
	// A multi-line secret (a PEM key) can leak one line at a time, or with
	// its newlines escaped.
	if strings.Contains(v, "\n") {
		for _, line := range strings.Split(v, "\n") {
			if line = strings.TrimSpace(line); len(line) >= 16 {
				r.needles = append(r.needles, line)
			}
		}
	}
}

func (r redactor) str(s string) string {
	if s == "" {
		return s
	}
	for _, re := range privateKeyPatterns {
		s = re.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	}
	for _, n := range r.needles {
		if strings.Contains(s, n) {
			s = strings.ReplaceAll(s, n, "[REDACTED]")
		}
	}
	return s
}

func (r redactor) strMap(m map[string]string) {
	for k, v := range m {
		m[k] = r.str(v)
	}
}

func (r redactor) asset(a *asset.CryptoAsset) {
	a.Location = r.str(a.Location)
	a.Algorithm = r.str(a.Algorithm)
	a.Evidence.Observed = r.str(a.Evidence.Observed)
	a.Fingerprint = r.str(a.Fingerprint)
	a.Product = r.str(a.Product)
	a.Owner = r.str(a.Owner)
	a.Path = r.str(a.Path)
	for i := range a.Tags {
		a.Tags[i] = r.str(a.Tags[i])
	}
	r.strMap(a.TagSources)
	r.strMap(a.Attributes)
}

func (r redactor) result(res *connector.Result) {
	for i := range res.Assets {
		r.asset(&res.Assets[i])
	}
	for i := range res.Notes {
		n := &res.Notes[i]
		n.Target, n.Probe, n.Detail = r.str(n.Target), r.str(n.Probe), r.str(n.Detail)
	}
	for i := range res.Targets {
		t := &res.Targets[i]
		t.Host, t.Port, t.Probe, t.SNI, t.URL, t.Source = r.str(t.Host), r.str(t.Port), r.str(t.Probe), r.str(t.SNI), r.str(t.URL), r.str(t.Source)
	}
}

func (r redactor) err(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(r.str(err.Error()))
}

func (r redactor) problems(ps []connector.Problem) []connector.Problem {
	for i := range ps {
		ps[i].Detail, ps[i].Fix = r.str(ps[i].Detail), r.str(ps[i].Fix)
	}
	return ps
}
