package abuse

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"

	"github.com/trick77/trakk/backend/internal/alert"
	"github.com/trick77/trakk/backend/internal/refdata"
	"github.com/trick77/trakk/backend/internal/store"
)

// Reader reads every site's address keys over [from, to), merged across the sites; complete false when part of the
// range read as nothing.
type Reader interface {
	AbuseKeys(ctx context.Context, from, to time.Time) ([]Key, bool, error)
}

// Job keeps the abusers list current: a pass reads the window's evidence, decides and merges it into the stored rows.
type Job struct {
	Store     *store.Store
	Read      Reader
	Ref       *refdata.Data  // Networks() for a key's kind, announced prefix and network; Bots() for the never-list
	Self      *Self          // nil: no detection (tests, simulator)
	Manual    []netip.Prefix // BACKEND_ABUSERS_NEVER
	AllowDocs bool           // simulator
	Every     time.Duration  // default 1h
	SelfEvery time.Duration  // default 24h: the outside lookups run daily, not hourly
	Window    time.Duration  // default 7 * 24h
	Log       *slog.Logger
	Now       func() time.Time
	Report    alert.Reporter

	selfAt time.Time // the last Self refresh, zero before the first
	// mu serializes the abuser rows' read-modify-write: a fetch's served clocks and a pass's merge each rewrite rows
	// whole, so one between the other's read and write would undo it.
	mu sync.Mutex
	// merging is called between a pass's read of the rows and its write (tests).
	merging func()

	// last guards the last pass's record: its start, whether its read was complete, its error text.
	last         sync.Mutex
	lastAt       time.Time
	lastComplete bool
	lastErr      string
}

// LastPass is the last pass's start, whether it read the whole window, and its error ("" when it succeeded); at is
// zero before the first pass.
func (j *Job) LastPass() (at time.Time, complete bool, err string) {
	j.last.Lock()
	defer j.last.Unlock()
	return j.lastAt, j.lastComplete, j.lastErr
}

func (j *Job) recordPass(at time.Time, complete bool, err error) {
	msg := ""
	if err != nil {
		msg, complete = err.Error(), false
	}
	j.last.Lock()
	defer j.last.Unlock()
	j.lastAt, j.lastComplete, j.lastErr = at, complete, msg
}

func (j *Job) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

func (j *Job) log() *slog.Logger {
	if j.Log != nil {
		return j.Log
	}
	return slog.Default()
}

// Run passes now, then every Every until ctx ends; a failed pass is logged and reported (job.failed, abusers).
func (j *Job) Run(ctx context.Context) {
	every := j.Every
	if every <= 0 {
		every = time.Hour
	}
	for wait := time.Duration(0); run.Sleep(ctx, wait); wait = every {
		err := j.Pass(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			j.log().Warn("Abusers pass failed, retried at the next wake", logging.Err(err))
		}
		alert.Fail(j.Report, alert.JobAbusers, err)
	}
}

// Never is the never-list as of now: the stored own addresses, the list's recent fetchers, the manual ranges, the
// bot list's ranges.
func (j *Job) Never(ctx context.Context) (*Never, error) { return j.never(ctx, j.now()) }

// never is Never at now. A fetcher counts from its first fetch, not from the next daily refresh; with its network:
// the fetchers are our firewalls' hosts.
func (j *Job) never(ctx context.Context, now time.Time) (*Never, error) {
	self, err := j.Store.SelfAddrs(ctx)
	if err != nil {
		return nil, err
	}
	fetches, err := j.Store.AbuserFetches(ctx)
	if err != nil {
		return nil, err
	}
	var nets *refdata.Networks
	if j.Ref != nil {
		nets = j.Ref.Networks()
	}
	for _, f := range fetches {
		a, err := netip.ParseAddr(f.Addr)
		if err != nil || f.LastAt.Before(now.Add(-selfForget)) {
			continue
		}
		s := store.SelfAddr{Addr: a.Unmap().String(), Source: "fetcher", SeenAt: f.LastAt}
		if as, p, ok := nets.LookupPrefix(a.Unmap()); ok {
			s.ASN, s.Prefix = as.ASN, p.String()
		}
		self = append(self, s)
	}
	o := NeverOptions{Manual: j.Manual, Self: self, AllowDocs: j.AllowDocs}
	if j.Ref != nil {
		o.Bots = j.Ref.Bots()
	}
	return NewNever(o), nil
}

// Pass runs one pass at Now: the own addresses refreshed when due, the window's keys read, decided and merged into the
// stored rows, the rows forgotten long ago pruned. LastPass records it.
func (j *Job) Pass(ctx context.Context) (err error) {
	now := j.now()
	complete := false
	defer func() { j.recordPass(now, complete, err) }()
	selfEvery := j.SelfEvery
	if selfEvery <= 0 {
		selfEvery = 24 * time.Hour
	}
	if j.Self != nil && (j.selfAt.IsZero() || !now.Before(j.selfAt.Add(selfEvery))) {
		if _, err := j.Self.Refresh(ctx, j.Store); err != nil {
			return err
		}
		j.selfAt = now
	}
	window := j.Window
	if window <= 0 {
		window = 7 * 24 * time.Hour
	}
	y, m, d := now.Add(-window).UTC().Date()
	from := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	keys, complete, err := j.Read.AbuseKeys(ctx, from, now)
	if err != nil {
		return err
	}
	var found []Finding
	if complete {
		never, err := j.never(ctx, now)
		if err != nil {
			return err
		}
		j.annotate(keys)
		found = Decide(keys, never.Blocks)
	} else {
		j.log().Warn("Abusers pass read partial data, nothing new listed")
	}
	rows, put, drop, err := j.merge(ctx, now, found, complete)
	if err != nil {
		return err
	}

	listed, expired := 0, 0
	byPrefix := map[string]store.Abuser{}
	for _, a := range rows {
		byPrefix[a.Prefix] = a
	}
	for _, a := range put {
		switch {
		case a.Live() && a.DecidedAt.Equal(now):
			if was, ok := byPrefix[a.Prefix]; !ok || !was.Live() {
				listed++
			}
		case !a.Live() && a.ExpiredAt.Equal(now):
			// Only a listing that ran ended; a proposal going back to its history never did.
			if was, ok := byPrefix[a.Prefix]; ok && was.Live() && !was.ServedAt.IsZero() {
				expired++
			}
		}
		byPrefix[a.Prefix] = a
	}
	for _, p := range drop {
		delete(byPrefix, p)
	}
	if listed > 0 || expired > 0 {
		live := 0
		for _, a := range byPrefix {
			if a.Live() {
				live++
			}
		}
		j.log().Info("Abusers updated", "listed", listed, "expired", expired, "live", live)
	}
	return nil
}

// merge folds found into the stored rows under the lock and prunes the rows forgotten long ago; rows is what it read.
func (j *Job) merge(ctx context.Context, now time.Time, found []Finding, complete bool) (rows, put []store.Abuser,
	drop []string, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if rows, err = j.Store.Abusers(ctx); err != nil {
		return nil, nil, nil, err
	}
	if j.merging != nil {
		j.merging()
	}
	put, drop = Merge(now, rows, found, complete)
	if len(put) > 0 || len(drop) > 0 {
		if err := j.Store.WriteAbusers(ctx, put, drop); err != nil {
			return nil, nil, nil, err
		}
	}
	if _, err := j.Store.PruneAbusers(ctx, now.Add(-Forget)); err != nil {
		return nil, nil, nil, err
	}
	return rows, put, drop, nil
}

// Serve is one fetch at now: the lines to hand out, the clocks of the rows served the first time started. Empty
// while no public own address is known.
func (j *Job) Serve(ctx context.Context, now time.Time) ([]string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	never, err := j.never(ctx, now)
	if err != nil {
		return nil, err
	}
	if never.NoSelf() {
		return nil, nil
	}
	rows, err := j.Store.Abusers(ctx)
	if err != nil {
		return nil, err
	}
	lines, served := Serve(now, rows, never.Blocks)
	if len(served) > 0 {
		// Their TTL clocks start with this fetch.
		if err := j.Store.WriteAbusers(ctx, served, nil); err != nil {
			return nil, err
		}
	}
	return lines, nil
}

// annotate fills each key's network kind and announced prefix from the AS data, and its network when the key has
// none.
func (j *Job) annotate(keys []Key) {
	if j.Ref == nil {
		return
	}
	nets := j.Ref.Networks()
	if nets == nil {
		return
	}
	for i := range keys {
		k := &keys[i]
		if as, p, ok := nets.LookupPrefix(k.Prefix.Addr()); ok {
			k.Announced = p
			if k.ASN == 0 {
				k.ASN = as.ASN
			}
		}
		if as, ok := nets.ByASN(k.ASN); ok {
			k.Kind = refdata.NetworkKind(as.Category)
		}
	}
}
