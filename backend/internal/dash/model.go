package dash

import (
	"encoding/json"

	"github.com/trick77/trakk/backend/internal/classify"
)

// bucketStats is one bucket's (or one of its slots') overview figures, sums over events.
//
// Table: -
type bucketStats struct {
	missing  bool // part of it holds no figures (plan.older)
	gap      bool // part of it was read as nothing (plan.gaps)
	visitors uniq // visitor ids (aud bots: address keys)
	views    float64
	starts   float64 // session starts: visits
	events   float64
	requests float64
	unknown  float64 // the unknown automated ones of requests
	errors   float64
	api      apiStats // a site of kind api only
}

// live counts the address keys seen in the last five minutes, people apart from the automated.
//
// Table: -
type live struct {
	Humans    int64 `json:"humans"`
	Automated int64 `json:"automated"`
}

// Collected are the collector's counts of a site (0: the requests without one) over whole hours, the hour not
// flushed yet included.
//
// Table: ingest_stat
type Collected struct {
	// Refused are the events refused (the rate) and the requests refused whole (rejected); Dropped the events lost
	// after they were taken (a full queue, a failed write); UnknownDomain the requests naming no configured site.
	Refused, Dropped, UnknownDomain int64
}

// dayState is one agg_day row as the dashboard needs it.
//
// Table: agg_day
type dayState struct {
	frozen, clean, raw bool
	builder            int64
}

// classInfo is one address key's stored class and its reasons for a day.
//
// Table: actor_class
type classInfo struct {
	class   string
	signals []string
}

// actor is one address key's events summed over a range.
//
// Table: event
type actor struct {
	key                     string
	visits, views, requests int64
	refused, events         int64
	first, last             int64 // first is only read for one actor (the visitor detail)
	ua                      string
	asn                     int64
	country                 string
	cls                     int
	browser                 bool
	// human: an event of the key is stamped human (a beacon is at once); its pending events are then a person's.
	human bool
	// other: an event of the key carries a class other than unknown (a raw piece's every event; an aggregate day's
	// latest event per part only, so a class the key left within a part of that day is missed).
	other bool
	// activeMS is the time the key was active: per piece (a UTC day at most), its latest event less its earliest,
	// summed; read only when asked (actorsRead's spans). Known limit: a key seen at 00:05 and 23:55 spans that day,
	// its pace reads low (toward fewer block candidates). dayMask holds a bit per UTC day with a request of it, bit 0
	// the read's first day: block windows are 31 days at most (24h, 7d, 30d, the 30 days of 90d and 12mo), a day
	// past bit 63 is not marked. A mask, not a count, so a run's or a network's keys add up to the union of their
	// days.
	activeMS int64
	dayMask  uint64
}

// humanKey is an address key a person used, and its network.
//
// Table: event
type humanKey struct {
	key string
	asn int64
}

// diagPass is the classifier's pass: a time it never reached is left out.
//
// Table: event
type diagPass struct {
	Started      any    `json:"started,omitempty"`
	Ended        any    `json:"ended,omitempty"`
	LastOK       any    `json:"last_ok,omitempty"`
	Running      bool   `json:"running"`
	RunningSince any    `json:"running_since,omitempty"`
	Error        string `json:"error"`
	// ReadUpto is the newest event id a successful pass covered: an event past it may still have the class it
	// was written with.
	ReadUpto      int64 `json:"read_upto"`
	NewestEventID int64 `json:"newest_event_id"`
	RememberedDay any   `json:"remembered_day,omitempty"`
}

// diagStored is the verdict a pass wrote for an address's day.
//
// Table: actor_class
type diagStored struct {
	Class     string          `json:"class"`
	Reasons   json.RawMessage `json:"reasons"`
	UpdatedAt any             `json:"updated_at"`
}

// diagClients are the day's figures read at the fetch (as_of "now"): what the next pass would see, not what the last
// one saw. NewestEventID beside the pass's read_upto says whether the two can differ.
//
// Table: event
type diagClients struct {
	AsOf          string               `json:"as_of"`
	NewestEventID int64                `json:"newest_event_id"`
	Site          classify.SiteFacts   `json:"site"`
	Rows          []classify.ClientDay `json:"rows"`
}

// diagEvent is one event of the address as the diagnostics list it.
//
// Table: event
type diagEvent struct {
	ID      int64           `json:"id"`
	T       any             `json:"t"`
	Source  string          `json:"source"`
	Kind    string          `json:"kind"`
	Name    string          `json:"name"`
	Cls     int             `json:"cls"` // the code: class reads a pending event (0) as unknown
	Class   string          `json:"class"`
	UA      string          `json:"ua"`
	Path    string          `json:"path"`
	Status  int             `json:"status"`
	Visitor string          `json:"visitor"`
	SID     string          `json:"sid"`
	Account string          `json:"account"`
	Props   json.RawMessage `json:"props"`
}
