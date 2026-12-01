package abuse

import (
	"context"
	"log/slog"
	"net/netip"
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

// Never is the never-list as of now: the stored own addresses, the manual ranges, the bot list's ranges.
func (j *Job) Never(ctx context.Context) (*Never, error) {
	self, err := j.Store.SelfAddrs(ctx)
	if err != nil {
		return nil, err
	}
	o := NeverOptions{Manual: j.Manual, Self: self, AllowDocs: j.AllowDocs}
	if j.Ref != nil {
		o.Bots = j.Ref.Bots()
	}
	return NewNever(o), nil
}

// Pass runs one pass at Now: the own addresses refreshed when due, the window's keys read, decided and merged into the
// stored rows, the rows forgotten long ago pruned.
func (j *Job) Pass(ctx context.Context) error {
	now := j.now()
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
		never, err := j.Never(ctx)
		if err != nil {
			return err
		}
		j.annotate(keys)
		found = Decide(keys, never.Blocks)
	} else {
		j.log().Warn("Abusers pass read partial data, nothing new listed")
	}
	rows, err := j.Store.Abusers(ctx)
	if err != nil {
		return err
	}
	put, drop := Merge(now, rows, found, complete)
	if len(put) > 0 || len(drop) > 0 {
		if err := j.Store.WriteAbusers(ctx, put, drop); err != nil {
			return err
		}
	}
	if _, err := j.Store.PruneAbusers(ctx, now.Add(-Forget)); err != nil {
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
			expired++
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
