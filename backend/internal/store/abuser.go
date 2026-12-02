package store

import (
	"context"
	"database/sql"
	"time"
)

// abuserCols are an abuser row's columns in scanAbuser's order.
const abuserCols = `prefix, asn, rule, evidence, strikes, decided_at, served_at, until_at, expired_at`

func scanAbuser(rows *sql.Rows) (Abuser, error) {
	var a Abuser
	var decided int64
	var served, until, expired sql.NullInt64
	if err := rows.Scan(&a.Prefix, &a.ASN, &a.Rule, &a.Evidence, &a.Strikes, &decided, &served, &until,
		&expired); err != nil {
		return a, err
	}
	a.DecidedAt, a.ServedAt, a.UntilAt, a.ExpiredAt = time.UnixMilli(decided), timeOf(served), timeOf(until),
		timeOf(expired)
	return a, nil
}

// timeOf is a nullable unix ms column as a time, NULL as the zero time.
func timeOf(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return time.UnixMilli(v.Int64)
}

// msOf is t as a nullable unix ms column, the zero time as NULL.
func msOf(t time.Time) sql.NullInt64 {
	if t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMilli(), Valid: true}
}

// The abuser reads: every row, or the live ones only; both by prefix.
const (
	abusersAll  = `SELECT ` + abuserCols + ` FROM abuser ORDER BY prefix`
	abusersLive = `SELECT ` + abuserCols + ` FROM abuser WHERE expired_at IS NULL ORDER BY prefix`
)

// Abusers are the list's rows, live and expired, by prefix.
func (s *Store) Abusers(ctx context.Context) ([]Abuser, error) {
	return s.abusers(ctx, abusersAll)
}

// LiveAbusers are the list's live rows, by prefix; expired ones stay stored for the strike ladder.
func (s *Store) LiveAbusers(ctx context.Context) ([]Abuser, error) {
	return s.abusers(ctx, abusersLive)
}

// abusers are the rows query (abusersAll or abusersLive) reads.
func (s *Store) abusers(ctx context.Context, query string) ([]Abuser, error) {
	rows, err := s.DB.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Abuser
	for rows.Next() {
		a, err := scanAbuser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// WriteAbusers writes the rows put, each whole, and deletes the prefixes drop, in one transaction.
func (s *Store) WriteAbusers(ctx context.Context, put []Abuser, drop []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, a := range put {
		if _, err := tx.ExecContext(ctx, `INSERT INTO abuser (`+abuserCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (prefix) DO UPDATE SET asn = excluded.asn, rule = excluded.rule, evidence = excluded.evidence,
			strikes = excluded.strikes, decided_at = excluded.decided_at, served_at = excluded.served_at,
			until_at = excluded.until_at, expired_at = excluded.expired_at`,
			a.Prefix, a.ASN, a.Rule, a.Evidence, a.Strikes, a.DecidedAt.UnixMilli(), msOf(a.ServedAt), msOf(a.UntilAt),
			msOf(a.ExpiredAt)); err != nil {
			return err
		}
	}
	for _, p := range drop {
		if _, err := tx.ExecContext(ctx, `DELETE FROM abuser WHERE prefix = ?`, p); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PruneAbusers deletes the rows that expired before before; live rows stay whatever their age.
func (s *Store) PruneAbusers(ctx context.Context, before time.Time) (int64, error) {
	return s.execRows(ctx, `DELETE FROM abuser WHERE expired_at < ?`, before.UnixMilli())
}

// NoteAbuserFetch counts a fetch of the list by addr at at with the key keyID names; the latest key wins.
func (s *Store) NoteAbuserFetch(ctx context.Context, addr, keyID string, at time.Time) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO abuser_fetch (addr, first_at, last_at, fetches, key_id)
		VALUES (?, ?, ?, 1, ?)
		ON CONFLICT (addr) DO UPDATE SET last_at = excluded.last_at, fetches = fetches + 1, key_id = excluded.key_id`,
		addr, at.UnixMilli(), at.UnixMilli(), keyID)
	return err
}

// AbuserFetches are the list's fetchers, latest fetch first.
func (s *Store) AbuserFetches(ctx context.Context) ([]AbuserFetch, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT addr, first_at, last_at, fetches, key_id FROM abuser_fetch
		ORDER BY last_at DESC, addr`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AbuserFetch
	for rows.Next() {
		var f AbuserFetch
		var first, last int64
		if err := rows.Scan(&f.Addr, &first, &last, &f.Fetches, &f.KeyID); err != nil {
			return nil, err
		}
		f.FirstAt, f.LastAt = time.UnixMilli(first), time.UnixMilli(last)
		out = append(out, f)
	}
	return out, rows.Err()
}

// SelfAddrs are the addresses never listed, by address.
func (s *Store) SelfAddrs(ctx context.Context) ([]SelfAddr, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT addr, source, host, asn, prefix, seen_at FROM self_addr ORDER BY addr`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SelfAddr
	for rows.Next() {
		var a SelfAddr
		var seen int64
		if err := rows.Scan(&a.Addr, &a.Source, &a.Host, &a.ASN, &a.Prefix, &seen); err != nil {
			return nil, err
		}
		a.SeenAt = time.UnixMilli(seen)
		out = append(out, a)
	}
	return out, rows.Err()
}

// PruneSelfAddrs deletes the own addresses last seen before before.
func (s *Store) PruneSelfAddrs(ctx context.Context, before time.Time) (int64, error) {
	return s.execRows(ctx, `DELETE FROM self_addr WHERE seen_at < ?`, before.UnixMilli())
}

// PutSelfAddrs writes rows, each whole, in one transaction.
func (s *Store) PutSelfAddrs(ctx context.Context, rows []SelfAddr) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, a := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT INTO self_addr (addr, source, host, asn, prefix, seen_at)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (addr) DO UPDATE SET source = excluded.source, host = excluded.host, asn = excluded.asn,
			prefix = excluded.prefix, seen_at = excluded.seen_at`, a.Addr, a.Source, a.Host, a.ASN, a.Prefix,
			a.SeenAt.UnixMilli()); err != nil {
			return err
		}
	}
	return tx.Commit()
}
