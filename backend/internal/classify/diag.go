package classify

import (
	"context"
	"slices"
	"time"

	"github.com/trick77/trakk/backend/internal/sites"
	"github.com/trick77/trakk/backend/internal/store"
)

// PassState is the pass as of now: why an address's events are still pending, or carry an older verdict.
type PassState struct {
	// Started is the running pass's start, or the last one's; Ended and Err are the last one's that is over, LastOK
	// the end of the last that succeeded. Zero: never.
	Started, Ended, LastOK time.Time
	Running                bool
	Err                    string // "" on success
	// LastID is the newest event id a successful pass covered, Day the UTC day the remembered classes are for.
	LastID, Day int64
}

// PassState reads the pass's state.
func (c *Classifier) PassState() PassState {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.pass
	p.LastID, p.Day = c.lastID, c.today
	return p
}

func (c *Classifier) passStarted(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pass.Started, c.pass.Running = at, true
}

func (c *Classifier) passEnded(at time.Time, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pass.Ended, c.pass.Running, c.pass.Err = at, false, ""
	if err != nil {
		c.pass.Err = err.Error()
		return
	}
	c.pass.LastOK = at
}

// Remembered is what Enrich stamps an actor's new events by: its class and its clients' own, as the last passes left
// them.
type Remembered struct {
	Day   int64 // the UTC day it holds for; events of any other are stamped by their instant class alone
	Class string
	// UAs are the clients' own classes by user agent, NotAPI the clients whose good answers tell nothing new
	// (knownActor).
	UAs    map[string]string
	NotAPI []string
}

// Remembered is a copy of what the classifier holds for an address key; false: nothing.
func (c *Classifier) Remembered(site int64, ipKey string) (Remembered, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.known[site][ipKey]
	if !ok {
		return Remembered{}, false
	}
	r := Remembered{Day: c.today, Class: codeName(k.cls), UAs: make(map[string]string, len(k.ua)),
		NotAPI: make([]string, 0, len(k.notAPI))}
	for ua, cls := range k.ua {
		r.UAs[ua] = codeName(cls)
	}
	for ua := range k.notAPI {
		r.NotAPI = append(r.NotAPI, ua)
	}
	slices.Sort(r.NotAPI)
	return r, true
}

func codeName(cls int) string {
	if n, ok := store.ClassNames[cls]; ok {
		return n
	}
	return "pending"
}

// ClientDay is one user agent's part of an actor's day, the figures of uaDay under their names there; Indicators are
// its probes by name.
type ClientDay struct {
	UA              string   `json:"ua"`
	N               int64    `json:"n"`
	Browser         int64    `json:"browser"`
	Server          int64    `json:"server"`
	Docs            int64    `json:"docs"`
	Pages           int64    `json:"pages"`
	Assets          int64    `json:"assets"`
	Delivered       int64    `json:"delivered"`
	Authed          int64    `json:"authed"`
	BeaconElsewhere bool     `json:"beacon_elsewhere"`
	Refused         int64    `json:"refused"`
	Webdriver       bool     `json:"webdriver"`
	NoFetch         int64    `json:"no_fetch"`
	NoLang          int64    `json:"no_lang"`
	NoSite          int64    `json:"no_site"`
	Engaged         int64    `json:"engaged"`
	Active          int64    `json:"active"`
	Indicators      []string `json:"indicators"`
	First           int64    `json:"first"` // unix ms, 0 without a server request
	Last            int64    `json:"last"`
}

// SiteFacts are siteFacts under their names there: what a verdict depends on beyond the actor's own figures.
type SiteFacts struct {
	Feed      bool `json:"feed"`
	Script    bool `json:"script"`
	FetchMeta bool `json:"fetch_meta"`
	Assets    bool `json:"assets"` // on the day asked, the others as of now
}

// ActorDay reads an actor's day (a UTC day number) as a pass now would, with the site's facts: its most frequent user
// agents, at most maxUAs.
func (c *Classifier) ActorDay(ctx context.Context, s *sites.Site, ipKey string, day int64) ([]ClientDay, SiteFacts, error) {
	m := actorKey{site: s.ID, key: ipKey, day: day}
	a, err := c.actorDay(ctx, s.ID, m.key, m.day)
	if err != nil {
		return nil, SiteFacts{}, err
	}
	f, err := c.factsNow(ctx, s)
	if err != nil {
		return nil, SiteFacts{}, err
	}
	if s.HasFeed {
		if f.assets, err = c.hasAssets(ctx, s.ID, m.day); err != nil {
			return nil, SiteFacts{}, err
		}
	}
	if err := c.beaconsElsewhere(ctx, s.ID, m, a.uas, f); err != nil {
		return nil, SiteFacts{}, err
	}
	if err := c.readProbes(ctx, s.ID, m, a.uas); err != nil {
		return nil, SiteFacts{}, err
	}
	out := make([]ClientDay, 0, len(a.uas))
	for _, g := range a.uas {
		out = append(out, ClientDay{UA: g.ua, N: g.n, Browser: g.browser, Server: g.server, Docs: g.docs,
			Pages: g.pages, Assets: g.assets, Delivered: g.delivered, Authed: g.authed,
			BeaconElsewhere: g.beaconElsewhere, Refused: g.refused, Webdriver: g.webdriver, NoFetch: g.noFetch,
			NoLang: g.noLang, NoSite: g.noSite, Engaged: g.engaged, Active: g.active, Indicators: indicators(g.probes),
			First: g.first, Last: g.last})
	}
	return out, SiteFacts{Feed: f.feed, Script: f.script, FetchMeta: f.fetchMeta, Assets: f.assets}, nil
}

// indicators names every family in f, a single one too: family.reason needs two.
func indicators(f family) []string {
	names := []string{}
	for i, n := range familyName {
		if f&(1<<i) != 0 {
			names = append(names, n)
		}
	}
	return names
}
