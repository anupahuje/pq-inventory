package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/config"
	"github.com/mvdmanish4/pq-inventory/internal/dashboard"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/internal/report"
	"github.com/mvdmanish4/pq-inventory/internal/store"
)

// snapshotSummary is the small record kept per snapshot for trend lines.
type snapshotSummary struct {
	Assets   int                   `json:"assets"`
	ByStatus map[policy.Status]int `json:"by_status"`
	Flagged  int                   `json:"flagged"`
}

// snapshot merges the latest successful result of every connection,
// applies the owners rules, classifies and ranks, and stores the report
// together with what changed since the snapshot before it.
func (s *Server) snapshot(ctx context.Context) error {
	s.snapMu.Lock()
	defer s.snapMu.Unlock()
	start := time.Now()

	conns, err := s.store.ListConnections(ctx)
	if err != nil {
		return err
	}
	var assets []asset.CryptoAsset
	var notes []asset.Note
	inputs := map[string]string{}
	counts := map[string]int{}
	for _, c := range conns {
		counts[c.Kind]++
		l, ok, err := s.store.LatestAssets(ctx, c.ID)
		if err != nil {
			return err
		}
		if ok {
			assets = append(assets, l.Assets...)
			notes = append(notes, l.Notes...)
		}
		if last, has, _ := s.store.LastRun(ctx, c.ID); has && last.FinishedAt != nil && !last.OK {
			detail := "the last run failed: " + last.Error
			if ok {
				detail += " (showing the result of " + l.Run.StartedAt.Format("2006-01-02 15:04 UTC") + ")"
			}
			notes = append(notes, asset.Note{Target: c.Name, Probe: c.Kind, Detail: detail})
			if failed, _ := s.store.RunNotes(ctx, c.ID); len(failed) > 0 {
				notes = append(notes, failed...)
			}
		}
	}
	for k, n := range counts {
		inputs[k] = fmt.Sprint(n)
	}

	ownersPath := filepath.Join(s.DataDir, OwnersFile)
	if _, statErr := os.Stat(ownersPath); statErr == nil {
		cfg, err := config.Load(ownersPath, true)
		if err != nil {
			// yaml errors can quote the file; name the problem only.
			notes = append(notes, asset.Note{Target: OwnersFile, Probe: "config", Detail: "the owners file in the data directory could not be read; owners and tags from it were not applied: " + firstLine(err.Error())})
		} else {
			cfg.Apply(assets)
		}
	}

	findings := policy.Evaluate(s.profile, assets, s.book.For)
	if findings == nil {
		findings = []policy.Finding{}
	}
	rep := report.Build(s.Version, s.profile, inputs, findings, notes, time.Since(start))

	now := time.Now().UTC()
	var changes []dashboard.Change
	if prev, ok, err := s.store.LatestSnapshot(ctx); err != nil {
		return err
	} else if ok {
		var before report.Report
		if err := json.Unmarshal(prev.Report, &before); err != nil {
			return fmt.Errorf("previous snapshot: %w", err)
		}
		// A purged report (after a disconnect) is a new baseline: nothing
		// to compare against.
		if before.Tool != "" {
			changes = diff(before.Findings, rep.Findings, now)
		}
	}
	if changes == nil {
		changes = []dashboard.Change{}
	}

	sum := snapshotSummary{Assets: len(rep.Findings), ByStatus: map[policy.Status]int{}}
	for _, f := range rep.Findings {
		sum.ByStatus[f.Classification.Status]++
		if f.Flagged {
			sum.Flagged++
		}
	}
	repJSON, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	sumJSON, _ := json.Marshal(sum)
	chJSON, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	_, err = s.store.SaveSnapshot(ctx, store.Snapshot{At: now, Summary: sumJSON, Report: repJSON, Changes: chJSON})
	return err
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// place identifies where an asset is, whatever algorithm is there now.
func place(a asset.CryptoAsset) string {
	return string(a.Source) + "\x00" + a.Location + "\x00" + string(a.Usage)
}

// diff compares two consecutive snapshots.
//
// An asset id that exists in both is "changed" when its status or
// algorithm differs. The asset id includes the algorithm, so a key that
// was replaced in place shows up as one id gone and another new; when
// exactly one of each shares source, location and usage they are paired
// into one "changed" entry. Everything else is "new" or "gone".
func diff(before, after []policy.Finding, at time.Time) []dashboard.Change {
	old := map[string]policy.Finding{}
	for _, f := range before {
		old[f.Asset.ID] = f
	}
	cur := map[string]bool{}
	var out []dashboard.Change
	var added, gone []policy.Finding
	for _, f := range after {
		cur[f.Asset.ID] = true
		b, ok := old[f.Asset.ID]
		switch {
		case !ok:
			added = append(added, f)
		case b.Classification.Status != f.Classification.Status || b.Asset.Algorithm != f.Asset.Algorithm:
			b := b
			out = append(out, dashboard.Change{At: at, Kind: "changed", Finding: f, Before: &b})
		}
	}
	for _, f := range before {
		if !cur[f.Asset.ID] {
			gone = append(gone, f)
		}
	}
	// Pair replacements in place.
	addedAt, goneAt := map[string][]int{}, map[string][]int{}
	for i, f := range added {
		addedAt[place(f.Asset)] = append(addedAt[place(f.Asset)], i)
	}
	for i, f := range gone {
		goneAt[place(f.Asset)] = append(goneAt[place(f.Asset)], i)
	}
	pairedAdded, pairedGone := map[int]bool{}, map[int]bool{}
	for p, ai := range addedAt {
		if gi := goneAt[p]; len(ai) == 1 && len(gi) == 1 {
			b := gone[gi[0]]
			out = append(out, dashboard.Change{At: at, Kind: "changed", Finding: added[ai[0]], Before: &b})
			pairedAdded[ai[0]], pairedGone[gi[0]] = true, true
		}
	}
	for i, f := range added {
		if !pairedAdded[i] {
			out = append(out, dashboard.Change{At: at, Kind: "new", Finding: f})
		}
	}
	for i, f := range gone {
		if !pairedGone[i] {
			out = append(out, dashboard.Change{At: at, Kind: "gone", Finding: f})
		}
	}
	order := map[string]int{"new": 0, "changed": 1, "gone": 2}
	sort.SliceStable(out, func(i, j int) bool {
		if order[out[i].Kind] != order[out[j].Kind] {
			return order[out[i].Kind] < order[out[j].Kind]
		}
		if out[i].Finding.Score != out[j].Finding.Score {
			return out[i].Finding.Score > out[j].Finding.Score
		}
		return out[i].Finding.Asset.ID < out[j].Finding.Asset.ID
	})
	return out
}
