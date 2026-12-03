package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/store"
)

// Schedule limits.
const (
	MinInterval = 5 * time.Minute
	// RetryAfter is how soon a failed run is tried again, when that is
	// sooner than the connection's interval.
	RetryAfter = 15 * time.Minute
)

// defaultIntervals by connection kind. Zero means "no timer": an import is
// re-read when its file changes.
var defaultIntervals = map[string]time.Duration{
	"github":  6 * time.Hour,
	"gcp":     6 * time.Hour,
	"domains": 24 * time.Hour,
	"import":  0,
}

const fallbackInterval = 6 * time.Hour

// ParseInterval reads a Connection.Config["interval"] value: a Go duration
// ("6h", "90m"), whole days ("1d", "7d"), or "manual" / "off" for no
// timer. Intervals below MinInterval are raised to it.
func ParseInterval(v string) (time.Duration, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "manual", "off", "never", "0":
		return 0, nil
	}
	var d time.Duration
	if days, ok := strings.CutSuffix(v, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n <= 0 || n > 365 {
			return 0, fmt.Errorf("interval %q: use for example 6h, 90m, 1d or manual", v)
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(v); err != nil || d <= 0 {
			return 0, fmt.Errorf("interval %q: use for example 6h, 90m, 1d or manual", v)
		}
	}
	if d < MinInterval {
		d = MinInterval
	}
	return d, nil
}

// intervalFor returns the rescan interval of a connection; 0 = no timer.
func intervalFor(c connector.Connection) time.Duration {
	if v := c.Config["interval"]; v != "" {
		if d, err := ParseInterval(v); err == nil {
			return d
		}
	}
	if d, ok := defaultIntervals[c.Kind]; ok {
		return d
	}
	return fallbackInterval
}

// nextRun says when a connection should run next. ok is false when it has
// no timer and nothing changed. A connection that never ran is due now.
func nextRun(c connector.Connection, last store.Run, hasRun bool, now time.Time) (at time.Time, ok bool) {
	if !hasRun {
		return now, true
	}
	if c.Kind == "import" {
		// Re-read when the file changed since the last run started.
		// Run times are stored in milliseconds; compare at that precision.
		if st, err := os.Stat(c.Config["path"]); err == nil && st.ModTime().Truncate(time.Millisecond).After(last.StartedAt) {
			return now, true
		}
	}
	iv := intervalFor(c)
	if iv == 0 {
		return time.Time{}, false
	}
	if last.FinishedAt != nil && !last.OK && iv > RetryAfter {
		iv = RetryAfter
	}
	return last.StartedAt.Add(iv), true
}

// schedule queues due connections until ctx is cancelled.
func (s *Server) schedule(ctx context.Context) {
	t := time.NewTicker(s.Tick)
	defer t.Stop()
	for {
		s.queueDue()
		select {
		case <-ctx.Done():
			return
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) queueDue() {
	conns, err := s.store.ListConnections(s.ctx)
	if err != nil {
		if s.ctx.Err() == nil {
			s.logf("scheduler: %v", err)
		}
		return
	}
	now := time.Now()
	for _, c := range conns {
		last, hasRun, err := s.store.LastRun(s.ctx, c.ID)
		if err != nil {
			continue
		}
		if at, ok := nextRun(c, last, hasRun, now); ok && !at.After(now) {
			s.queue(c.ID)
		}
	}
}

// queue starts a run of the connection unless one is in flight, in which
// case one more run follows it. Never more than one run per connection at
// a time, and at most MaxConcurrentRuns overall.
func (s *Server) queue(connID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return
	}
	if s.running[connID] {
		s.again[connID] = true
		return
	}
	s.running[connID] = true
	s.wg.Add(1)
	go s.worker(connID)
}

func (s *Server) isRunning(connID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running[connID]
}

func (s *Server) worker(connID string) {
	defer s.wg.Done()
	for {
		select {
		case s.sem <- struct{}{}:
			s.runOnce(connID)
			<-s.sem
		case <-s.ctx.Done():
		}
		s.mu.Lock()
		if s.again[connID] && s.ctx.Err() == nil {
			delete(s.again, connID)
			s.mu.Unlock()
			continue
		}
		delete(s.again, connID)
		delete(s.running, connID)
		s.mu.Unlock()
		return
	}
}

// build makes the connector of a connection.
func (s *Server) build(c connector.Connection) (connector.Connector, error) {
	k, ok := connector.Lookup(c.Kind)
	if !ok || k.New == nil {
		return nil, fmt.Errorf("this build has no %q connector", c.Kind)
	}
	return k.New(c, s.deps())
}

// targetsFor is the union of the targets every other connection proved in
// its latest successful run.
func (s *Server) targetsFor(ctx context.Context, connID string) []connector.Target {
	conns, err := s.store.ListConnections(ctx)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []connector.Target
	for _, c := range conns {
		if c.ID == connID {
			continue
		}
		l, ok, err := s.store.LatestAssets(ctx, c.ID)
		if err != nil || !ok {
			continue
		}
		for _, t := range l.Targets {
			if k := targetKey(t); !seen[k] {
				seen[k] = true
				out = append(out, t)
			}
		}
	}
	return out
}

func targetKey(t connector.Target) string {
	return strings.Join([]string{strings.ToLower(t.Host), t.Port, t.Probe, t.SNI, t.URL}, "\x00")
}

func targetSet(ts []connector.Target) string {
	keys := make([]string, 0, len(ts))
	for _, t := range ts {
		keys = append(keys, targetKey(t))
	}
	sort.Strings(keys)
	return strings.Join(keys, "\x01")
}

// collect runs the connector. A panic in a connector fails the run, not
// the server.
func (s *Server) collect(ctx context.Context, c connector.Connection) (res connector.Result, err error) {
	defer func() {
		if p := recover(); p != nil {
			res, err = connector.Result{}, fmt.Errorf("the %s connector crashed: %v", c.Kind, p)
		}
	}()
	conn, err := s.build(c)
	if err != nil {
		return res, err
	}
	if tc, ok := conn.(connector.TargetConsumer); ok {
		tc.SetTargets(s.targetsFor(ctx, c.ID))
	}
	return conn.Collect(ctx)
}

// runOnce reads one connection, stores the redacted result and rebuilds
// the snapshot.
func (s *Server) runOnce(connID string) {
	c, err := s.store.GetConnection(s.ctx, connID)
	if err != nil {
		return // disconnected in the meantime
	}
	var before string
	if l, ok, _ := s.store.LatestAssets(s.ctx, connID); ok {
		before = targetSet(l.Targets)
	}
	runID, err := s.store.BeginRun(s.ctx, connID)
	if err != nil {
		if s.ctx.Err() == nil {
			s.logf("%s %s: %v", c.Kind, c.Name, err)
		}
		return
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(s.ctx, s.RunTimeout)
	res, runErr := s.collect(ctx, c)
	cancel()
	if s.ctx.Err() != nil {
		return // shutting down: AbandonRuns closes the run at next start
	}

	red := s.redactorFor(connID)
	red.result(&res)
	runErr = red.err(runErr)
	if runErr != nil {
		res.Assets, res.Targets = nil, nil
	}
	if err := s.store.FinishRun(s.ctx, runID, res, runErr); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Disconnected while it ran. Nothing was stored; drop anything
			// the connector saved in the secrets store meanwhile.
			s.secrets.DeleteAll(connID)
			return
		}
		s.logf("%s %s: storing the run failed: %v", c.Kind, c.Name, err)
		return
	}
	took := time.Since(start).Round(100 * time.Millisecond)
	if runErr != nil {
		s.logf("%s %s: run failed after %s: %v", c.Kind, c.Name, took, runErr)
	} else {
		s.logf("%s %s: %d assets, %d notes in %s", c.Kind, c.Name, len(res.Assets), len(res.Notes), took)
	}
	if err := s.snapshot(s.ctx); err != nil && s.ctx.Err() == nil {
		s.logf("snapshot: %v", err)
	}
	if runErr == nil && targetSet(res.Targets) != before {
		s.queueTargetConsumers(connID)
	}
}

// queueTargetConsumers reruns connections that probe other connections'
// targets (the domains connector) after those targets changed.
func (s *Server) queueTargetConsumers(except string) {
	conns, err := s.store.ListConnections(s.ctx)
	if err != nil {
		return
	}
	for _, c := range conns {
		if c.ID == except {
			continue
		}
		conn, err := s.build(c)
		if err != nil {
			continue
		}
		if _, ok := conn.(connector.TargetConsumer); ok {
			s.queue(c.ID)
		}
	}
}
