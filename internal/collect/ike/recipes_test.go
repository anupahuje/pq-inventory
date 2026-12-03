package ike

import (
	"strings"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

// Each kind of IKE asset must land on its own recipe in recipes/ike.yaml,
// not on a TLS recipe or the manual-review fallback.
func TestRecipesCoverIKEAssets(t *testing.T) {
	book, err := fix.Load()
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{accept: []uint16{2, 14, 19, 20, 22, 31}, redirect: map[uint16]uint16{15: 21}, silentOn: []uint16{21}}
	opt := fastOpt()
	opt.Timeout = 50 * time.Millisecond
	as, _ := scan(t, f, opt)
	want := map[string]string{
		"DH-1024":     "ike-remove-small-modp",
		"DH-2048":     "ike-remove-small-modp",
		"DH-1024-160": "ike-remove-rfc5114-groups",
		"ECDH-P256":   "ike-remove-weak-curves",
		"X25519":      "ike-remove-weak-curves",
		"ECDH-P384":   "ike-enable-pq", // the summary asset
		"ECDH-P521":   "ike-responder-preferred",
	}
	if len(as) != len(want) {
		t.Fatalf("assets: %v", keys(byAlg(as)))
	}
	for _, a := range as {
		// The status a profile would give does not matter for these recipes.
		got := book.For(policy.Finding{Asset: a, Classification: policy.Classification{Status: "at-risk"}})
		if got.RecipeID != want[a.Algorithm] {
			t.Errorf("%s (%s): recipe %s, want %s", a.Algorithm, a.Attributes["role"], got.RecipeID, want[a.Algorithm])
		}
		for _, s := range got.Steps {
			if containsUnfilled(s) {
				t.Errorf("%s: unfilled placeholder in %q", a.Algorithm, s)
			}
		}
	}

	h := &fake{accept: []uint16{20, 16}, addke: []uint16{37}}
	as, _ = scan(t, h, fastOpt())
	for _, a := range as {
		st := policy.Status("stopgap")
		got := book.For(policy.Finding{Asset: a, Classification: policy.Classification{Status: st}})
		w := "ike-classical-fallback"
		if a.Attributes["role"] == RoleHybrid {
			w = "ike-hybrid-ok"
		}
		if got.RecipeID != w {
			t.Errorf("%s: recipe %s, want %s", a.Algorithm, got.RecipeID, w)
		}
	}
}

func containsUnfilled(s string) bool { return strings.Contains(s, "(not observed)") }
