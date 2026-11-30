package dash

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/trakk/backend/internal/insight"
	"github.com/trick77/trakk/backend/internal/store"
)

func sus(key string, n, asn int64) blockKey {
	return blockKey{key: key, requests: n, asn: asn, suspect: true}
}

func candIDs(cs []blockCand) []string {
	out := []string{}
	for _, c := range cs {
		out = append(out, c.id())
	}
	return out
}

func TestBlockCands(t *testing.T) {
	hosting := func(asn int64) bool { return asn == 64500 }
	// /24s of 198.51.0.0/16, two suspect keys each, 400 requests per block.
	blocks := func(asn int64, thirds ...int) []blockKey {
		var out []blockKey
		for _, b := range thirds {
			out = append(out, sus(fmt.Sprintf("198.51.%d.1", b), 250, asn), sus(fmt.Sprintf("198.51.%d.2", b), 150, asn))
		}
		return out
	}
	for _, tc := range []struct {
		name  string
		keys  []blockKey
		total int64
		want  []string
	}{
		{"address", []blockKey{sus("192.0.2.1", 500, 64501), sus("192.0.2.200", 10, 64501),
			{key: "192.0.2.9", requests: 1000, asn: 64501, human: true}}, 2000,
			[]string{"block:addr:192.0.2.1"}},
		{"address below share", []blockKey{sus("192.0.2.1", 500, 64501)}, 6000, []string{}},
		{"two keys one block", []blockKey{sus("192.0.2.1", 200, 64501), sus("192.0.2.2", 150, 64501)}, 1000,
			[]string{"block:net:192.0.2.0/24"}},
		{"address in its block", []blockKey{sus("192.0.2.1", 400, 64501), sus("192.0.2.2", 150, 64501)}, 1000,
			[]string{"block:net:192.0.2.0/24"}},
		{"a human in the block", []blockKey{sus("192.0.2.1", 400, 64501), sus("192.0.2.2", 150, 64501),
			{key: "192.0.2.3", requests: 1, asn: 64501, human: true}}, 1000, []string{"block:addr:192.0.2.1"}},
		{"impure block", []blockKey{sus("192.0.2.1", 200, 64501), sus("192.0.2.2", 150, 64501),
			{key: "192.0.2.3", requests: 100, asn: 64501}}, 1000, []string{}},
		{"other classes never", []blockKey{{key: "192.0.2.1", requests: 900, asn: 64501},
			{key: "192.0.2.2", requests: 900, asn: 64501}}, 1000, []string{}},
		{"siblings", blocks(64501, 100, 101), 1000, []string{"block:net:198.51.100.0/23"}},
		{"three", blocks(64501, 100, 101, 102), 1200, []string{"block:net:198.51.100.0/23+198.51.102.0/24"}},
		{"gap", blocks(64501, 100, 102), 800, []string{"block:net:198.51.100.0/24", "block:net:198.51.102.0/24"}},
		{"unaligned pair", blocks(64501, 101, 102), 800, []string{"block:net:198.51.101.0/24+198.51.102.0/24"}},
		{"two networks", append(blocks(64501, 100), blocks(64502, 101)...), 800,
			[]string{"block:net:198.51.100.0/24", "block:net:198.51.101.0/24"}},
		{"ipv6 siblings", []blockKey{sus("2001:db8:0:1::/64", 200, 64501), sus("2001:db8:0:2::/64", 200, 64501),
			sus("2001:db8:1:1::/64", 200, 64501), sus("2001:db8:1:2::/64", 200, 64501)}, 1000,
			[]string{"block:net:2001:db8::/47"}},
		{"hosting network", append(blocks(64500, 100, 102), sus("203.0.113.5", 400, 64500)), 1300,
			[]string{"block:as:64500"}},
		{"isp network", append(blocks(64501, 100, 102), sus("203.0.113.5", 400, 64501)), 1300,
			[]string{"block:addr:203.0.113.5", "block:net:198.51.100.0/24", "block:net:198.51.102.0/24"}},
		{"hosting with a human", append(append(blocks(64500, 100, 102), sus("203.0.113.5", 400, 64500)),
			blockKey{key: "203.0.113.9", requests: 1, asn: 64500, human: true}), 1300,
			[]string{"block:addr:203.0.113.5", "block:net:198.51.100.0/24", "block:net:198.51.102.0/24"}},
		{"the three largest", []blockKey{sus("192.0.4.1", 700, 1), sus("192.0.2.1", 900, 1), sus("192.0.3.1", 800, 1),
			sus("192.0.5.1", 600, 1)}, 3000, []string{"block:addr:192.0.2.1", "block:addr:192.0.3.1",
			"block:addr:192.0.4.1"}},
	} {
		if got := candIDs(blockCands(tc.keys, tc.total, hosting)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestBlockFact(t *testing.T) {
	var keys []blockKey
	// Seven /24s of 198.51.0.0/16 in four runs: the three largest stay.
	for _, b := range []int{0, 1, 4, 5, 6, 8, 10} {
		keys = append(keys, sus(fmt.Sprintf("198.51.%d.1", b), 200, 64501), sus(fmt.Sprintf("198.51.%d.2", b), 100, 64501))
	}
	cs := blockCands(keys, 3000, func(int64) bool { return false })
	if got := candIDs(cs); !slices.Equal(got, []string{"block:net:198.51.4.0/23+198.51.6.0/24",
		"block:net:198.51.0.0/23", "block:net:198.51.10.0/24"}) {
		t.Fatalf("%v", got)
	}
	// One run of six prefixes: the text names the network only, every prefix is a part with its own figure.
	run := blockCand{kind: "net", key: "198.51.100.1", asn: 64501, requests: 600, keys: 3}
	for i, b := range []int{100, 102, 104, 106, 108, 110} {
		p := idxPrefix(true, blockIdx(mustPrefix(t, fmt.Sprintf("198.51.%d.0/24", b))), 0)
		run.prefixes = append(run.prefixes, p)
		run.blocks = append(run.blocks, blockSusp{p, int64(50 + 10*i)})
	}
	f := blockFact(run, 1200, "AS64501 Example", "last 7 d")
	if f.ID != "block:net:198.51.100.0/24+198.51.110.0/24" ||
		f.Text != "Automation only, no humans, in AS64501 Example" {
		t.Errorf("%s: %q", f.ID, f.Text)
	}
	if !slices.Equal(f.Parts, []insight.Part{{Label: "198.51.100.0/24", Figure: "50"},
		{Label: "198.51.102.0/24", Figure: "60"}, {Label: "198.51.104.0/24", Figure: "70"},
		{Label: "198.51.106.0/24", Figure: "80"}, {Label: "198.51.108.0/24", Figure: "90"},
		{Label: "198.51.110.0/24", Figure: "100"}}) {
		t.Errorf("parts %+v", f.Parts)
	}
	if got := blockText(run, ""); got != "Automation only, no humans, in AS64501" {
		t.Errorf("%q", got)
	}
	// No network known: never "in AS0".
	for _, c := range []blockCand{{kind: "addr", key: "192.0.2.1"}, {kind: "net", prefixes: run.prefixes}} {
		if got := blockText(c, ""); got != "Automation only, no humans" {
			t.Errorf("%s: %q", c.kind, got)
		}
	}
	if !slices.Equal(f.Detail, []string{"3 addresses, all unknown automated", "no human seen there in the last 7 d",
		"50 % of all requests"}) || f.Figure != "600" || f.Unit != "requests from" || f.Kind != "automation" ||
		f.Score != 750 || f.Target.Panel != "visitors" || f.Target.Filter["key"] != "198.51.100.1" {
		t.Errorf("%+v", f)
	}
	one := blockFact(blockCand{kind: "addr", key: "192.0.2.1", asn: 64501, requests: 400, keys: 1}, 1000, "",
		"last 24 h")
	if one.Text != "Automation only, no humans, in AS64501" || one.Detail[0] != "1 address, unknown automated" ||
		!slices.Equal(one.Parts, []insight.Part{{Label: "192.0.2.1", Figure: "400"}}) {
		t.Errorf("%+v", one)
	}
	// A block holding known bots or pending keys beside its unknown automated ones says so.
	for others, want := range map[int]string{1: "2 unknown automated, 1 other non-human address",
		2: "2 unknown automated, 2 other non-human addresses"} {
		keys := []blockKey{sus("192.0.2.1", 250, 64501), sus("192.0.2.2", 150, 64501)}
		for i := range others {
			keys = append(keys, blockKey{key: fmt.Sprintf("192.0.2.%d", 10+i), requests: 5, asn: 64501})
		}
		cs := blockCands(keys, 1000, func(int64) bool { return false })
		if len(cs) != 1 || cs[0].others != others {
			t.Fatalf("%d others: %+v", others, cs)
		}
		if d := blockFact(cs[0], 1000, "", "last 24 h").Detail[0]; d != want {
			t.Errorf("%d others: %q", others, d)
		}
	}
	as := blockFact(blockCand{kind: "as", asn: 64500, requests: 1500, keys: 9}, 2000, "AS64500 Host", "last 30 d")
	if as.ID != "block:as:64500" || as.Text != "Automation only, no humans: AS64500 Host" || as.Parts != nil ||
		as.Target.Panel != "log" ||
		as.Target.Filter["asn"] != "64500" || as.Target.Filter["kind"] != "request" {
		t.Errorf("%+v", as)
	}
}

// A candidate names the client its suspect keys made the most requests under, as the visitor rows name it, and how
// many others they used; a key it does not hold, or no suspect, counts for none.
func TestBlockClients(t *testing.T) {
	key := func(k string, n int64, ua string) blockKey {
		b := sus(k, n, 64501)
		b.ua = ua
		return b
	}
	one := []blockKey{key("192.0.2.1", 250, "Exabot/3.0"), key("192.0.2.2", 150, "Mozilla/5.0 (compatible; Exabot/3.0)"),
		key("203.0.113.1", 900, "curl/8.4.0"), {key: "192.0.2.3", requests: 5, asn: 64501, ua: "zgrab/0.x"}}
	cs := blockCands(one, 1000, func(int64) bool { return false })
	blockClients(cs, one, clientName)
	i := slices.IndexFunc(cs, func(c blockCand) bool { return c.id() == "block:net:192.0.2.0/24" })
	if i < 0 || cs[i].client != "Exabot/3.0" || cs[i].clients != 1 {
		t.Fatalf("%+v", cs)
	}
	if d := blockFact(cs[i], 1000, "", "last 24 h").Detail; !slices.Equal(d, []string{
		"2 unknown automated, 1 other non-human address", "client: Exabot/3.0", "no human seen there in the last 24 h",
		"40 % of all requests"}) {
		t.Errorf("%q", d)
	}
	many := []blockKey{key("192.0.2.1", 200, "python-requests/2.32.3"), key("192.0.2.2", 150, "curl/8.4.0"),
		key("192.0.2.3", 150, "Go-http-client/1.1"), key("192.0.2.4", 100, "python-requests/2.32.3")}
	cs = blockCands(many, 1000, func(int64) bool { return false })
	blockClients(cs, many, clientName)
	if len(cs) != 1 || blockClient(cs[0]) != "client: python-requests/2.32.3 and 2 others" {
		t.Fatalf("%+v", cs)
	}
	two := blockCand{client: "curl/8.4.0", clients: 2}
	if got := blockClient(two); got != "client: curl/8.4.0 and 1 other" {
		t.Errorf("%q", got)
	}
}

// A real run's prefixes each carry the suspect requests of the blocks they hold, adding up to the figure.
func TestBlockRunParts(t *testing.T) {
	never := func(int64) bool { return false }
	var keys []blockKey
	// Six contiguous /24s, 198.51.100-105: covered by 198.51.100.0/22 and 198.51.104.0/23.
	for b := 100; b < 106; b++ {
		keys = append(keys, sus(fmt.Sprintf("198.51.%d.1", b), int64(b*2), 64501), sus(fmt.Sprintf("198.51.%d.2", b), 100,
			64501))
	}
	cs := blockCands(keys, 1500, never)
	if len(cs) != 1 {
		t.Fatalf("%v", candIDs(cs))
	}
	f := blockFact(cs[0], 1500, "", "last 7 d")
	want := []insight.Part{{Label: "198.51.100.0/22", Figure: "1212"}, {Label: "198.51.104.0/23", Figure: "618"}}
	if !slices.Equal(f.Parts, want) || f.Figure != "1830" {
		t.Errorf("%s %+v, want %+v", f.Figure, f.Parts, want)
	}
	// Two sibling /24s merge into one /23: one part with their sum.
	sib := blockCands([]blockKey{sus("198.51.100.1", 250, 64501), sus("198.51.100.2", 150, 64501),
		sus("198.51.101.1", 200, 64501), sus("198.51.101.2", 100, 64501)}, 1000, never)
	if len(sib) != 1 {
		t.Fatalf("%v", candIDs(sib))
	}
	if got := blockFact(sib[0], 1000, "", "last 7 d").Parts; !slices.Equal(got,
		[]insight.Part{{Label: "198.51.100.0/23", Figure: "700"}}) {
		t.Errorf("%+v", got)
	}
}

func TestDropCoveredSpikes(t *testing.T) {
	set := blockSet{asn: map[string]int64{"192.0.2.1": 64501, "203.0.113.4": 64500, "198.51.100.7": 64502},
		cands: []blockCand{{kind: "addr", key: "192.0.2.1", asn: 64501, requests: 300},
			{kind: "net", asn: 64502, prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
				requests: 6257},
			{kind: "as", asn: 64500, requests: 100}}}
	value := map[string]float64{"spike:net:64500": 5000, "spike:net:64501": 1000, "spike:net:64502": 6257,
		"spike:net:64503": 500}
	var facts []insight.Fact
	for _, id := range []string{"spike:addr:192.0.2.1", "spike:addr:192.0.2.2", "spike:addr:198.51.100.7",
		"spike:addr:203.0.113.4", "spike:net:64500", "spike:net:64501", "spike:net:64502", "spike:net:64503",
		"block:as:64500"} {
		facts = append(facts, insight.Fact{ID: id, Value: value[id]})
	}
	var got []string
	for _, f := range dropCoveredSpikes(facts, set) {
		got = append(got, f.ID)
	}
	// A whole network candidate takes its network's spike whatever it holds; a run holding all of 64502's requests
	// takes its spike too; an address holding 30 % of 64501's leaves it standing.
	if !slices.Equal(got, []string{"spike:addr:192.0.2.2", "spike:net:64501", "spike:net:64503",
		"block:as:64500"}) {
		t.Errorf("%v", got)
	}
}

// A key a person used since the range (today) is human before any merge: it rules out its own address, block and
// network, and the narrower candidates the network would have replaced stand.
func TestBlockHumansSince(t *testing.T) {
	hosting := func(asn int64) bool { return asn == 64500 }
	keys := func() []blockKey {
		return []blockKey{sus("198.51.100.1", 250, 64500), sus("198.51.100.2", 150, 64500),
			sus("198.51.102.1", 250, 64500), sus("198.51.102.2", 150, 64500), sus("203.0.113.5", 400, 64500)}
	}
	for _, tc := range []struct {
		name   string
		humans []humanKey
		want   []string
	}{
		{"none", nil, []string{"block:as:64500"}},
		{"another block of the network", []humanKey{{"198.51.104.9", 64500}},
			[]string{"block:addr:203.0.113.5", "block:net:198.51.100.0/24", "block:net:198.51.102.0/24"}},
		{"in a block", []humanKey{{"198.51.100.77", 64500}},
			[]string{"block:addr:203.0.113.5", "block:net:198.51.102.0/24"}},
		{"the address itself", []humanKey{{"203.0.113.5", 64500}},
			[]string{"block:net:198.51.100.0/24", "block:net:198.51.102.0/24"}},
	} {
		if got := candIDs(blockCands(withHumans(keys(), tc.humans), 1300, hosting)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Three unknown automated addresses of one /24 make it a block candidate on Noteworthy, naming the block and its
// largest address; their spikes and their network's are the candidate's. The alert rules never see one.
func TestBlockCandidateOnNoteworthy(t *testing.T) {
	r := blockRig(t, 2*time.Hour)
	_, body := r.get(t, "noteworthy", p(feedSite, "range", "24h", "findings", "all"))
	var item map[string]any
	netSpike := false
	for _, x := range body["items"].([]any) {
		m := x.(map[string]any)
		if m["id"] == "block:net:198.51.100.0/24" {
			item = m
		}
		netSpike = netSpike || m["id"] == "spike:net:64500"
		if id := m["id"].(string); strings.HasPrefix(id, "spike:addr:") {
			t.Errorf("a spike the block candidate names: %s", id)
		}
	}
	if item == nil {
		t.Fatalf("no block candidate: %v", body["items"])
	}
	if netSpike { // the run holds all of its network's requests: the network's spike is the candidate's
		t.Errorf("a network spike the block candidate holds: %v", body["items"])
	}
	if !strings.HasPrefix(item["text"].(string), "Automation only, no humans, in AS64500") || item["figure"] != "450" ||
		item["unit"] != "requests from" {
		t.Errorf("%v", item)
	}
	if parts := fmt.Sprint(item["parts"]); parts != "[map[figure:450 label:198.51.100.0/24]]" {
		t.Errorf("parts %s", parts)
	}
	detail := fmt.Sprint(item["detail"])
	if detail != "[3 addresses, all unknown automated client: no user agent no human seen there in the last 24 h "+
		"100 % of all requests]" {
		t.Errorf("detail %s", detail)
	}
	target := item["target"].(map[string]any)
	if target["panel"] != "visitors" || target["filter"].(map[string]any)["key"] != "198.51.100.1" {
		t.Errorf("target %v", target)
	}
	feed, _ := r.s.Sites.Lookup(feedSite)
	facts, _, err := r.s.Findings(t.Context(), feed, r.end.Add(time.Minute), DefaultThresholds())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range facts {
		if strings.HasPrefix(f.ID, "block:") {
			t.Errorf("an alert finding: %s", f.ID)
		}
	}
}

// blockRig holds three unknown automated addresses of 198.51.100.0/24 (450 requests) ago before the rig's end, and
// extra events.
func blockRig(t *testing.T, ago time.Duration, extra ...store.Event) *rig {
	t.Helper()
	r := newRig(t, 0, 0, nil)
	site, _ := r.s.Sites.Lookup(feedSite)
	var evs []store.Event
	at := r.end.Add(-ago).UnixMilli()
	for i, n := range []int{200, 150, 100} {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		for j := range n {
			evs = append(evs, store.Event{SiteID: site.ID, TS: at - int64(j)*1000, Source: "server",
				Kind: "request", IP: ip, IPKey: ip, ASN: 64500, Template: "GET /x", Status: 200, Cls: store.ClsUnknown})
		}
	}
	for _, e := range extra {
		e.SiteID = site.ID
		evs = append(evs, e)
	}
	if err := r.s.DB.InsertEvents(t.Context(), evs); err != nil {
		t.Fatal(err)
	}
	return r
}

func blockIDs(t *testing.T, r *rig, rng string) []string {
	t.Helper()
	code, body := r.get(t, "noteworthy", p(feedSite, "range", rng, "findings", "all"))
	if code != 200 {
		t.Fatal(rng, code, body)
	}
	var out []string
	for _, x := range body["items"].([]any) {
		if id := x.(map[string]any)["id"].(string); strings.HasPrefix(id, "block:") {
			out = append(out, id)
		}
	}
	return out
}

// A person in the block today, after the closed range, rules the candidate out.
func TestBlockCandidateHumanToday(t *testing.T) {
	ip := "198.51.100.9"
	r := blockRig(t, 2*time.Hour, store.Event{TS: rigEnd.Add(-10 * time.Minute).UnixMilli(), Source: "browser",
		Kind: "page_view", IP: ip, IPKey: ip, ASN: 64500, UA: "Mozilla/5.0", Template: "/", Path: "/", Cls: store.ClsHuman})
	if got := blockIDs(t, r, "24h"); len(got) != 0 {
		t.Errorf("a candidate holding today's person: %v", got)
	}
}

// A quarter or a year asks for no block candidates.
func TestBlockCandidateRanges(t *testing.T) {
	r := blockRig(t, 50*time.Hour)
	for rng, want := range map[string]int{"7d": 1, "30d": 1, "90d": 0, "12mo": 0} {
		if got := blockIDs(t, r, rng); len(got) != want {
			t.Errorf("%s: %v", rng, got)
		}
	}
}

// blockQuery is the rig's query of a range on the feed site, as a page asks it.
func blockQuery(t *testing.T, r *rig, rng string) *query {
	t.Helper()
	q, err := r.s.parse(httptest.NewRequest(http.MethodGet, "/?site="+feedSite+"&range="+rng, nil))
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// The persons since the range are read over the whole span to now, a day per statement, however long it is.
func TestHumansSinceSpansDays(t *testing.T) {
	var evs []store.Event
	for _, ago := range []time.Duration{40 * time.Hour, 20 * time.Hour, time.Hour} {
		ip := fmt.Sprintf("192.0.2.%d", int(ago.Hours()))
		evs = append(evs, store.Event{TS: rigEnd.Add(-ago).UnixMilli(), Source: "browser", Kind: "page_view", IP: ip,
			IPKey: ip, ASN: 64501, UA: "Mozilla/5.0", Template: "/", Path: "/", Cls: store.ClsHuman})
	}
	r := blockRig(t, 2*time.Hour, evs...)
	var mu sync.Mutex
	var spans []int64
	traceSQL = func(q string, args []any) {
		if strings.Contains(q, "cls = ?") && strings.Contains(q, "MAX(asn)") {
			mu.Lock()
			defer mu.Unlock()
			spans = append(spans, args[2].(int64)-args[1].(int64))
		}
	}
	t.Cleanup(func() { traceSQL = nil })
	q := blockQuery(t, r, "7d")
	got, err := r.s.humansSince(t.Context(), q, rigEnd.Add(-50*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, h := range got {
		keys = append(keys, h.key)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"192.0.2.1", "192.0.2.20", "192.0.2.40"}) {
		t.Errorf("%v", keys)
	}
	if len(spans) < 3 {
		t.Errorf("%d statements over 50 h", len(spans))
	}
	for _, n := range spans {
		if n > dayMS {
			t.Errorf("a statement over %d ms", n)
		}
	}
}

// A key some other class in the range (a known bot early on) is no suspect, though its latest class is unknown.
func TestBlockCandidateWholeRange(t *testing.T) {
	var evs []store.Event
	for j := range 5 {
		evs = append(evs, store.Event{TS: rigEnd.Add(-3*time.Hour).UnixMilli() - int64(j)*1000, Source: "server",
			Kind: "request", IP: "198.51.100.1", IPKey: "198.51.100.1", ASN: 64500, UA: "ExampleBot/1",
			Template: "GET /x", Status: 200, Cls: store.ClsBot, Svc: "ExampleBot"})
	}
	if got := blockIDs(t, blockRig(t, 2*time.Hour, evs...), "24h"); len(got) != 0 {
		t.Errorf("a key once a known bot counted unknown automated: %v", got)
	}
}

// A day of the range read as nothing (its aggregates not clean, its raw gone) gives no candidates, and says so.
func TestBlockCandidateUnreadDay(t *testing.T) {
	r := blockRig(t, 50*time.Hour)
	site, _ := r.s.Sites.Lookup(feedSite)
	day := rigEnd.Add(-4*24*time.Hour).UnixMilli() / dayMS
	if _, err := r.s.DB.DB.Exec(`INSERT INTO agg_day (site_id, day, frozen, raw) VALUES (?, ?, 0, 0)`, site.ID,
		day); err != nil {
		t.Fatal(err)
	}
	q := blockQuery(t, r, "7d")
	var facts []insight.Fact
	set, err := r.s.blockCandidates(t.Context(), q, 450, func(f insight.Fact) { facts = append(facts, f) })
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 0 || len(set.cands) != 0 || !q.unknown["blocks"] {
		t.Errorf("facts %v, unknown %v", facts, q.unknown)
	}
	// The same range with the day's rows complete holds the candidate.
	if _, err := r.s.DB.DB.Exec(`DELETE FROM agg_day WHERE site_id = ? AND day = ?`, site.ID, day); err != nil {
		t.Fatal(err)
	}
	if got := blockIDs(t, r, "7d"); len(got) != 1 {
		t.Errorf("%v", got)
	}
	// A day the size cap took the per-address rows of: no candidates either, and said so.
	if _, err := r.s.DB.DB.Exec(`INSERT INTO agg_day (site_id, day, frozen, addrs_cut) VALUES (?, ?, 1, 1)`, site.ID,
		day); err != nil {
		t.Fatal(err)
	}
	q = blockQuery(t, r, "7d")
	if set, err := r.s.blockCandidates(t.Context(), q, 450, func(insight.Fact) {}); err != nil || len(set.cands) != 0 ||
		!q.unknown["blocks"] {
		t.Errorf("addrs cut: %v %v %v", err, set.cands, q.unknown)
	}
}
