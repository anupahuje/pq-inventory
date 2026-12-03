package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Defaults for the Certificate Transparency lookup.
const (
	CTBaseURL  = "https://crt.sh/"
	CTMaxNames = 2000
	CTCacheTTL = 24 * time.Hour
	CTTimeout  = 45 * time.Second

	ctMaxBody = 64 << 20
)

// CT looks up names under an apex in Certificate Transparency logs through
// crt.sh. This is the one call pq-inventory makes to a host that is not a
// scan target: it sends the apex domain name to crt.sh, a third party. It
// is therefore opt-in, and callers must say so where the user turns it on.
//
// The request is GET https://crt.sh/?q=%25.<apex>&output=json ("%." is
// crt.sh's wildcard for "any name under"). The JSON interface is public
// but not formally documented or versioned; the fields read here
// (name_value, common_name) are the ones community clients rely on.
type CT struct {
	HTTP     *http.Client  // nil = a client with CTTimeout
	BaseURL  string        // empty = CTBaseURL
	MaxNames int           // 0 = CTMaxNames
	TTL      time.Duration // 0 = CTCacheTTL
	Now      func() time.Time

	mu    sync.Mutex
	cache map[string]ctEntry
}

type ctEntry struct {
	names     []string
	truncated bool
	at        time.Time
}

type ctRow struct {
	NameValue  string `json:"name_value"`
	CommonName string `json:"common_name"`
}

func (c *CT) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Lookup returns the names under apex that appear in logged certificates:
// lowercased, wildcards stripped, deduplicated, sorted, and capped at
// MaxNames (truncated says the cap was hit). Names not under the apex are
// dropped. Results are cached in memory for TTL.
func (c *CT) Lookup(ctx context.Context, apex string) (names []string, truncated bool, err error) {
	apex = CleanHost(apex)
	if apex == "" || !strings.Contains(apex, ".") {
		return nil, false, fmt.Errorf("invalid apex domain")
	}
	ttl := c.TTL
	if ttl == 0 {
		ttl = CTCacheTTL
	}
	c.mu.Lock()
	if e, ok := c.cache[apex]; ok && c.now().Sub(e.at) < ttl {
		c.mu.Unlock()
		return append([]string{}, e.names...), e.truncated, nil
	}
	c.mu.Unlock()

	base := c.BaseURL
	if base == "" {
		base = CTBaseURL
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, false, err
	}
	u.RawQuery = url.Values{"q": {"%." + apex}, "output": {"json"}}.Encode()
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: CTTimeout}
	}
	ctx, cancel := context.WithTimeout(ctx, CTTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "pq-inventory")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("crt.sh lookup for %s: %w", apex, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("crt.sh lookup for %s: HTTP %d", apex, resp.StatusCode)
	}
	var rows []ctRow
	if err := json.NewDecoder(io.LimitReader(resp.Body, ctMaxBody)).Decode(&rows); err != nil {
		return nil, false, fmt.Errorf("crt.sh lookup for %s: %w", apex, err)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		// name_value holds one name per line.
		for _, n := range append(strings.Split(r.NameValue, "\n"), r.CommonName) {
			if h := CleanHost(n); h != "" && Owned(h, []string{apex}) {
				seen[h] = true
			}
		}
	}
	names = make([]string, 0, len(seen))
	for h := range seen {
		names = append(names, h)
	}
	// Shortest first, then alphabetical: when the cap cuts the list, the
	// names closest to the apex are the ones kept.
	sort.Slice(names, func(i, j int) bool {
		if di, dj := strings.Count(names[i], "."), strings.Count(names[j], "."); di != dj {
			return di < dj
		}
		return names[i] < names[j]
	})
	limit := c.MaxNames
	if limit == 0 {
		limit = CTMaxNames
	}
	if len(names) > limit {
		names, truncated = names[:limit], true
	}
	c.mu.Lock()
	if c.cache == nil {
		c.cache = map[string]ctEntry{}
	}
	c.cache[apex] = ctEntry{names: append([]string{}, names...), truncated: truncated, at: c.now()}
	c.mu.Unlock()
	return names, truncated, nil
}
