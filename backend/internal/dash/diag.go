package dash

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/trick77/ship/kit/ratelimit"

	"github.com/trick77/trakk/backend/internal/apix"
	"github.com/trick77/trakk/backend/internal/sites"
)

// diagPage is the events one answer holds.
const diagPage = 200

type diagDay struct {
	Date string `json:"date"`
	From any    `json:"from"`
	To   any    `json:"to"`
}

// diagRemembered is what new events of the address are stamped by now. Applies: it holds for the day asked; for any
// other it explains nothing there.
type diagRemembered struct {
	Class   string            `json:"class"`
	UAs     map[string]string `json:"uas"`
	NotAPI  []string          `json:"not_api"`
	Day     string            `json:"day"`
	LastOK  any               `json:"last_ok"`
	Applies bool              `json:"applies"`
}

// diagAsk is one address's day, checked; before is 0 on the first page.
type diagAsk struct {
	site        *sites.Site
	key         string
	day, before int64
}

// handleDiag is GET /api/dash/diag: the classifier's pass and, with site and addr, why that address's events of one
// UTC day carry the class they do.
func (s *Server) handleDiag(w http.ResponseWriter, r *http.Request) {
	ask, err := s.parseDiag(r)
	if err != nil {
		apix.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	out := map[string]any{}
	if s.Classifier != nil {
		// The state first: a pass ending meanwhile then shows too few events read, never too many.
		p := s.Classifier.PassState()
		b := diagPass{Started: iso(p.Started), Ended: iso(p.Ended), LastOK: iso(p.LastOK), Running: p.Running,
			Error: p.Err, ReadUpto: p.LastID}
		if p.Running {
			b.RunningSince = b.Started
		}
		if p.Day > 0 {
			b.RememberedDay = dayDate(p.Day)
		}
		if err := s.row(ctx, `SELECT COALESCE(MAX(id), 0) FROM event`).Scan(&b.NewestEventID); err != nil {
			s.fail(w, r, err)
			return
		}
		out["classifier"] = b
	}
	if ask != nil {
		if err := s.diagAddr(ctx, *ask, out); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	apix.JSON(w, http.StatusOK, out)
}

// parseDiag reads the parameters; nil without an address to look at.
func (s *Server) parseDiag(r *http.Request) (*diagAsk, error) {
	v := r.URL.Query()
	domain, addr := v.Get("site"), v.Get("addr")
	switch {
	case domain == "" && addr == "":
		return nil, nil
	case domain == "":
		return nil, errors.New("addr needs a site")
	case addr == "":
		return nil, errors.New("site needs an addr")
	}
	site, ok := s.Sites.Lookup(domain)
	if !ok {
		return nil, errors.New("unknown site")
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, errors.New("addr is an address")
	}
	// The key the collector stores: an IPv6 address stands for its /64.
	ask := &diagAsk{site: site, key: ratelimit.Key(a.String()), day: ms(utcDay(s.now().UTC())) / dayMS}
	if d := v.Get("day"); d != "" {
		t, err := time.Parse(time.DateOnly, d)
		if err != nil {
			return nil, errors.New("day is a UTC day, YYYY-MM-DD")
		}
		ask.day = ms(t) / dayMS
	}
	if b := v.Get("before"); b != "" {
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n <= 0 {
			return nil, errors.New("before is the cursor an answer's next gave")
		}
		ask.before = n
	}
	return ask, nil
}

// diagAddr adds the address's blocks to out.
func (s *Server) diagAddr(ctx context.Context, ask diagAsk, out map[string]any) error {
	from, to := ask.day*dayMS, (ask.day+1)*dayMS
	out["day"] = diagDay{Date: dayDate(ask.day), From: iso(time.UnixMilli(from)), To: iso(time.UnixMilli(to))}

	stored, err := s.diagStored(ctx, ask)
	if err != nil {
		return err
	}
	out["stored"] = stored

	if s.Classifier != nil {
		var rem *diagRemembered
		if k, ok := s.Classifier.Remembered(ask.site.ID, ask.key); ok {
			rem = &diagRemembered{Class: k.Class, UAs: k.UAs, NotAPI: k.NotAPI, Day: dayDate(k.Day),
				LastOK: iso(s.Classifier.PassState().LastOK), Applies: k.Day == ask.day}
		}
		out["remembered"] = rem

		// The id before the figures: they then hold at least the events up to it.
		c := diagClients{AsOf: "now"}
		if err := s.row(ctx, `SELECT COALESCE(MAX(id), 0) FROM event `+byActor+`
			WHERE site_id = ? AND ip_key = ? AND ts >= ? AND ts < ?`, ask.site.ID, ask.key, from, to).
			Scan(&c.NewestEventID); err != nil {
			return err
		}
		if c.Rows, c.Site, err = s.Classifier.ActorDay(ctx, ask.site, ask.key, ask.day); err != nil {
			return err
		}
		out["clients"] = c
	}

	events, next, err := s.diagEvents(ctx, ask, from, to)
	if err != nil {
		return err
	}
	out["events"], out["next"] = events, next
	return nil
}

// diagStored is the verdict a pass wrote for the day, nil for none.
func (s *Server) diagStored(ctx context.Context, ask diagAsk) (*diagStored, error) {
	var d diagStored
	var reasons string
	var at int64
	err := s.row(ctx, `SELECT class, reasons, updated_at FROM actor_class WHERE site_id = ? AND ip_key = ? AND day = ?`,
		ask.site.ID, ask.key, ask.day).Scan(&d.Class, &reasons, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d.Reasons, d.UpdatedAt = rawJSON(reasons), isoMS(at)
	return &d, nil
}

// diagEvents is a page of the address's events of the day, newest id first, and the next page's cursor.
func (s *Server) diagEvents(ctx context.Context, ask diagAsk, from, to int64) ([]diagEvent, string, error) {
	cond, args := "", []any{ask.site.ID, ask.key, from, to}
	if ask.before > 0 {
		cond, args = " AND id < ?", append(args, ask.before)
	}
	// The page's ids off the actor index alone: sorted with their props, a crawler's whole day is read for one page.
	rows, err := s.query(ctx, `SELECT id, ts, source, kind, name, cls, ua, path, status, visitor, sid, account, props
		FROM event WHERE id IN (SELECT id FROM event `+byActor+` WHERE site_id = ? AND ip_key = ? AND ts >= ?
			AND ts < ?`+cond+` ORDER BY id DESC LIMIT `+strconv.Itoa(diagPage+1)+`) ORDER BY id DESC`, args...)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rows.Close() }()
	out := []diagEvent{}
	for rows.Next() {
		var e diagEvent
		var ts int64
		var props string
		if err := rows.Scan(&e.ID, &ts, &e.Source, &e.Kind, &e.Name, &e.Cls, &e.UA, &e.Path, &e.Status, &e.Visitor,
			&e.SID, &e.Account, &props); err != nil {
			return nil, "", err
		}
		e.T, e.Class, e.Props = iso(time.UnixMilli(ts)), classOf(e.Cls), rawJSON(props)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	if len(out) <= diagPage {
		return out, "", nil
	}
	out = out[:diagPage]
	return out, strconv.FormatInt(out[diagPage-1].ID, 10), nil
}

// rawJSON passes stored JSON through, null for none. Text that is no JSON goes out as a string: raw, it would fail
// the encoder after the 200 is sent, and the answer be empty.
func rawJSON(v string) json.RawMessage {
	switch {
	case v == "":
		return nil
	case json.Valid([]byte(v)):
		return json.RawMessage(v)
	}
	b, _ := json.Marshal(v)
	return b
}

// dayDate is a UTC day number's date.
func dayDate(day int64) string { return time.UnixMilli(day * dayMS).UTC().Format(time.DateOnly) }
