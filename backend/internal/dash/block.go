package dash

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/trakk/backend/internal/classify"
	"github.com/trick77/trakk/backend/internal/insight"
	"github.com/trick77/trakk/backend/internal/store"
)

// Block candidates' thresholds: an address, a run of blocks or a hosting network whose requests are unknown
// automation with no human in it, at a machine's pace over its active time. A share of the domain's requests would
// measure the site's size, not the source: the same scraper read as 10 % of a small site and 0.1 % of a big one,
// and one hard day as a harmless share of a long range.
const (
	blockMinRequests     = 300
	blockMinPace         = 0.1  // requests a second over the active time: one every 10 s
	blockPurity          = 0.90 // the least part of a block's or a network's requests its suspect keys made
	blockASMinRequests   = 1000
	blockASMinCandidates = 3
	maxBlockFindings     = 3
	blockCoversNet       = 0.8 // the least part of a network spike's requests its network's candidates hold to take it
	blockWindowDays      = 30  // 90d and 12mo look for candidates in the last 30 closed days, as the 30d view
)

// blockKey is one address key's requests over the range as the block candidates read them. suspect: its class is
// unknown automated and none of its events is a person's. ua is its user agent (the latest); activeMS and dayMask its
// active time and days (actor).
type blockKey struct {
	key      string
	requests int64
	asn      int64
	ua       string
	activeMS int64
	dayMask  uint64
	suspect  bool
	human    bool
}

// blockCand is one block candidate: an address ("addr"), a run of contiguous blocks of one network ("net") or a whole
// network ("as"). requests and keys are its suspect keys' requests and count, others the other non-human keys in it
// (known bots, monitors, pending); key is the address, a run's largest. blocks are a run's blocks with their suspect
// requests, for each prefix's own figure. activeMS is the sum of its suspect keys' active times, dayMask the union of
// their days: keys taking turns (one a day, each slow) add up to a slow pace on many days, a farm hammering in
// parallel (each key fast) to their average pace; the longest key's time alone would read the turn-takers as one
// fast source. client is the client name (no version) its suspect keys made the most requests under, clients the
// number of names among them ("" and 0 until blockClients set them).
type blockCand struct {
	kind     string
	key      string
	prefixes []netip.Prefix
	blocks   []blockSusp
	asn      int64
	requests int64
	activeMS int64
	dayMask  uint64
	keys     int
	others   int
	client   string
	clients  int
}

// blockSusp is one block of a run and its suspect keys' requests.
type blockSusp struct {
	p    netip.Prefix
	susp int64
}

// prefixSums are the suspect requests in each of a run's prefixes, in prefix order: every block lies in exactly one,
// so they add up to the run's requests.
func (c blockCand) prefixSums() []int64 {
	out := make([]int64, len(c.prefixes))
	for _, b := range c.blocks {
		if i := slices.IndexFunc(c.prefixes, func(p netip.Prefix) bool { return p.Contains(b.p.Addr()) }); i >= 0 {
			out[i] += b.susp
		}
	}
	return out
}

// pace is n requests a second over activeMS, a second at least.
func pace(n, activeMS int64) float64 { return float64(n) * 1000 / float64(max(activeMS, 1000)) }

// passes: requests at least minN, at least blockMinPace over activeMS.
func passes(n, activeMS, minN int64) bool { return n >= minN && pace(n, activeMS) >= blockMinPace }

// blockIdx is a block's (a /24, or an IPv6 /48) place among its family's blocks: the next block is the next index.
func blockIdx(p netip.Prefix) uint64 {
	a := p.Addr()
	if a.Is4() {
		b := a.As4()
		return uint64(binary.BigEndian.Uint32(b[:]) >> 8)
	}
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8]) >> 16
}

// idxPrefix is the prefix of 2^k blocks from index idx.
func idxPrefix(is4 bool, idx uint64, k int) netip.Prefix {
	if is4 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(idx<<8)) //nolint:gosec // an IPv4 /24's index is below 2^24
		return netip.PrefixFrom(netip.AddrFrom4(b), 24-k)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], idx<<16)
	return netip.PrefixFrom(netip.AddrFrom16(b), 48-k)
}

// cover is the minimal exact CIDR cover of the blocks first to last (indices, inclusive): sibling pairs merge
// upward, never past the run's own blocks.
func cover(is4 bool, first, last uint64) []netip.Prefix {
	var out []netip.Prefix
	for start := first; start <= last; {
		k := 0
		for k < 24 {
			size := uint64(1) << (k + 1)
			if start%size != 0 || start+size-1 > last {
				break
			}
			k++
		}
		out = append(out, idxPrefix(is4, start, k))
		next := start + uint64(1)<<k
		if next <= start { // wrapped: the family's last block
			break
		}
		start = next
	}
	return out
}

// blockCands finds the block candidates among keys, the largest first, at most maxBlockFindings. hosting says whether
// an ASN is a hosting network's.
func blockCands(keys []blockKey, hosting func(asn int64) bool) []blockCand {
	type blk struct {
		p                netip.Prefix
		all, susp        int64
		suspects, others int
		human            bool
		asn, top         int64 // asn: the largest suspect key's; top its requests
		topKey           string
		activeMS         int64 // its suspect keys' summed, dayMask their days' union
		dayMask          uint64
	}
	blocks := map[netip.Prefix]*blk{}
	type asSums struct {
		all, susp        int64
		suspects, others int
		human            bool
		activeMS         int64
		dayMask          uint64
	}
	nets := map[int64]*asSums{}
	var addrs []blockCand
	for _, k := range keys {
		if k.asn != 0 {
			n := nets[k.asn]
			if n == nil {
				n = &asSums{}
				nets[k.asn] = n
			}
			n.all += k.requests
			n.human = n.human || k.human
			if k.suspect {
				n.susp += k.requests
				n.suspects++
				n.activeMS, n.dayMask = n.activeMS+k.activeMS, n.dayMask|k.dayMask
			} else if !k.human {
				n.others++
			}
		}
		if k.suspect && passes(k.requests, k.activeMS, blockMinRequests) {
			addrs = append(addrs, blockCand{kind: "addr", key: k.key, asn: k.asn, requests: k.requests, keys: 1,
				activeMS: k.activeMS, dayMask: k.dayMask})
		}
		p, ok := blockOf(k.key)
		if !ok {
			continue
		}
		b := blocks[p]
		if b == nil {
			b = &blk{p: p}
			blocks[p] = b
		}
		b.all += k.requests
		b.human = b.human || k.human
		if k.suspect {
			b.susp += k.requests
			b.suspects++
			b.activeMS, b.dayMask = b.activeMS+k.activeMS, b.dayMask|k.dayMask
			if b.topKey == "" || k.requests > b.top || (k.requests == b.top && k.key < b.topKey) {
				b.top, b.topKey, b.asn = k.requests, k.key, k.asn
			}
		} else if !k.human {
			b.others++
		}
	}
	var cands []*blk
	for _, b := range blocks {
		if b.suspects >= 2 && !b.human && passes(b.susp, b.activeMS, blockMinRequests) &&
			float64(b.susp) >= blockPurity*float64(b.all) {
			cands = append(cands, b)
		}
	}
	// An address inside a candidate block is that block's.
	addrs = slices.DeleteFunc(addrs, func(c blockCand) bool {
		p, ok := blockOf(c.key)
		return ok && blocks[p] != nil && slices.Contains(cands, blocks[p])
	})
	// Runs: contiguous blocks of one network and family.
	slices.SortFunc(cands, func(a, b *blk) int {
		return cmp.Or(cmp.Compare(a.asn, b.asn), cmp.Compare(boolInt(!a.p.Addr().Is4()), boolInt(!b.p.Addr().Is4())),
			cmp.Compare(blockIdx(a.p), blockIdx(b.p)))
	})
	var runs []blockCand
	for i := 0; i < len(cands); {
		j := i + 1
		for j < len(cands) && cands[j].asn == cands[i].asn && cands[j].p.Addr().Is4() == cands[i].p.Addr().Is4() &&
			blockIdx(cands[j].p) == blockIdx(cands[j-1].p)+1 {
			j++
		}
		run := blockCand{kind: "net", asn: cands[i].asn,
			prefixes: cover(cands[i].p.Addr().Is4(), blockIdx(cands[i].p), blockIdx(cands[j-1].p))}
		var top int64
		for _, b := range cands[i:j] {
			run.requests += b.susp
			run.blocks = append(run.blocks, blockSusp{b.p, b.susp})
			run.keys += b.suspects
			run.others += b.others
			run.activeMS, run.dayMask = run.activeMS+b.activeMS, run.dayMask|b.dayMask
			if run.key == "" || b.top > top || (b.top == top && b.topKey < run.key) {
				top, run.key = b.top, b.topKey
			}
		}
		runs = append(runs, run)
		i = j
	}
	out := append(runs, addrs...)
	// A hosting network with enough candidates and nothing but unknown automation is one candidate.
	count := map[int64]int{}
	for _, c := range out {
		if c.asn != 0 {
			count[c.asn]++
		}
	}
	whole := map[int64]bool{}
	for asn, n := range count {
		s := nets[asn]
		if n >= blockASMinCandidates && hosting(asn) && !s.human && float64(s.susp) >= blockPurity*float64(s.all) &&
			passes(s.susp, s.activeMS, blockASMinRequests) {
			whole[asn] = true
		}
	}
	out = slices.DeleteFunc(out, func(c blockCand) bool { return whole[c.asn] })
	for asn := range whole {
		s := nets[asn]
		out = append(out, blockCand{kind: "as", asn: asn, requests: s.susp, keys: s.suspects, others: s.others,
			activeMS: s.activeMS, dayMask: s.dayMask})
	}
	slices.SortFunc(out, func(a, b blockCand) int {
		return cmp.Or(cmp.Compare(b.requests, a.requests), cmp.Compare(a.id(), b.id()))
	})
	return out[:min(len(out), maxBlockFindings)]
}

// holds says whether the candidate names the address key k of network asn: the address, a prefix holding it, the
// network.
func (c blockCand) holds(k string, asn int64) bool {
	switch c.kind {
	case "addr":
		return c.key == k
	case "net":
		a, err := netip.ParseAddr(strings.TrimSuffix(k, "/64"))
		return err == nil && slices.ContainsFunc(c.prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	return asn != 0 && c.asn == asn
}

// withHumans marks the keys a person used since the range (the open part) human, adding those the range did not
// hold with no requests: each rules out its address, block and network before any merge, so a candidate narrower
// than the one it rules out still stands.
func withHumans(keys []blockKey, humans []humanKey) []blockKey {
	at := map[string]int{}
	for i, k := range keys {
		at[k.key] = i
	}
	for _, h := range humans {
		if i, ok := at[h.key]; ok {
			keys[i].human, keys[i].suspect = true, false
			if keys[i].asn == 0 {
				keys[i].asn = h.asn
			}
			continue
		}
		at[h.key] = len(keys)
		keys = append(keys, blockKey{key: h.key, asn: h.asn, human: true})
	}
	return keys
}

// id is the candidate's fact id: its kind and key, stable.
func (c blockCand) id() string {
	switch c.kind {
	case "addr":
		return "block:addr:" + c.key
	case "net":
		id := "block:net:" + c.prefixes[0].String()
		if len(c.prefixes) > 1 {
			id += "+" + c.prefixes[len(c.prefixes)-1].String()
		}
		return id
	}
	return "block:as:" + strconv.FormatInt(c.asn, 10)
}

// blockClients sets each candidate's client from the suspect keys it holds: the client name (as the visitor rows
// show it, without its version: one tool at two versions is one client) with the most requests among them, the
// smaller name on a tie, and how many names they have. name derives a user agent's client name.
func blockClients(cands []blockCand, keys []blockKey, name func(ua string) string) {
	names := map[string]string{}
	for i := range cands {
		c := &cands[i]
		sums := map[string]int64{}
		for _, k := range keys {
			if !k.suspect || !c.holds(k.key, k.asn) {
				continue
			}
			n, ok := names[k.ua]
			if !ok {
				n = detailName(name(k.ua))
				names[k.ua] = n
			}
			sums[n] += k.requests
		}
		c.client, c.clients = "", len(sums)
		var top int64
		for n, v := range sums {
			if c.client == "" || v > top || (v == top && n < c.client) {
				c.client, top = n, v
			}
		}
	}
}

// maxClientName is the most characters of a client name a detail shows.
const maxClientName = 40

// detailName is a client name as a candidate's detail shows it: without its version, valid UTF-8 first (an invalid
// byte replaced: classify.Client cuts a raw user agent by bytes, and its name feeds stored dimensions as it is),
// then cut by characters, never inside one.
func detailName(n string) string {
	if i := strings.IndexByte(n, '/'); i > 0 {
		n = n[:i]
	}
	n = strings.ToValidUTF8(n, "�")
	if r := []rune(n); len(r) > maxClientName {
		n = string(r[:maxClientName])
	}
	return n
}

// blockText is the candidate's line, a finding and no advice: its network only, the address or prefixes are its
// parts ("… in <network>"); a whole network is the line's subject ("…: <network>"). name is the network's, "" for
// none.
func blockText(c blockCand, name string) string {
	const finding = "Automation only, no humans"
	as := name
	if as == "" && c.asn != 0 {
		as = "AS" + strconv.FormatInt(c.asn, 10)
	}
	switch {
	case c.kind == "as":
		return finding + ": " + cmp.Or(as, "AS"+strconv.FormatInt(c.asn, 10))
	case as == "":
		return finding
	}
	return finding + ", in " + as
}

// noUA is classify.Client's name for an empty user agent.
var noUA = classify.Client("")

// blockClient is the candidate's client detail: its top client name, and how many others its keys used. No user
// agent is no client name: "no user agent sent", so the model is never handed one to describe.
func blockClient(c blockCand) string {
	head := "client: " + c.client
	if c.client == noUA {
		head = "no user agent sent"
		switch c.clients {
		case 1:
			return head
		case 2:
			return head + ", and 1 other client"
		}
		return fmt.Sprintf("%s, and %d other clients", head, c.clients-1)
	}
	switch c.clients {
	case 0, 1:
		return head
	case 2:
		return head + " and 1 other"
	}
	return fmt.Sprintf("%s and %d others", head, c.clients-1)
}

// blockPace is the candidate's pace over its active time, rounded: "~4 requests a second", "~1 request every 3 s",
// "~1 request every 2 min"; with " on N days" unless days is false (the 24h view: its day is the human line's).
func blockPace(c blockCand, days bool) string {
	p := pace(c.requests, c.activeMS)
	var out string
	switch every := math.Round(1 / p); {
	case p >= 1.5:
		out = fmt.Sprintf("~%s requests a second", num(math.Round(p)))
	case every <= 1:
		out = "~1 request a second"
	case every < 60:
		out = fmt.Sprintf("~1 request every %s s", num(every))
	default:
		out = fmt.Sprintf("~1 request every %s min", num(math.Round(1/p/60)))
	}
	switch d := max(bits.OnesCount64(c.dayMask), 1); {
	case !days:
		return out
	case d == 1:
		return out + " on 1 day"
	default:
		return fmt.Sprintf("%s on %d days", out, d)
	}
}

// blockParts are what the candidate names, each with its own suspect requests: the address, or every prefix of a
// run; none for a whole network.
func blockParts(c blockCand) []insight.Part {
	switch c.kind {
	case "addr":
		return []insight.Part{{Label: c.key, Figure: num(float64(c.requests))}}
	case "net":
		sums := c.prefixSums()
		out := make([]insight.Part, len(c.prefixes))
		for i, p := range c.prefixes {
			out[i] = insight.Part{Label: p.String(), Figure: num(float64(sums[i]))}
		}
		return out
	}
	return nil
}

// blockFact is the candidate's finding, total the window's server requests (its score only: a share of the same
// days, so a 90d or 12mo view ranks it as the 30d view does); rangeL names the window ("last 7 d"), days whether the
// pace says on how many days (not in the 24h view).
func blockFact(c blockCand, total int64, name, rangeL string, days bool) insight.Fact {
	var addrs string
	switch {
	case c.keys == 1 && c.others == 0:
		addrs = "1 address, unknown automated"
	case c.others == 0:
		addrs = fmt.Sprintf("%d addresses, all unknown automated", c.keys)
	case c.others == 1:
		addrs = fmt.Sprintf("%d unknown automated, 1 other non-human address", c.keys)
	default:
		addrs = fmt.Sprintf("%d unknown automated, %d other non-human addresses", c.keys, c.others)
	}
	target := insight.Target{Panel: "visitors", Filter: map[string]string{"key": c.key}}
	if c.kind == "as" {
		target = insight.Target{Panel: "log", Filter: map[string]string{"kind": "request",
			"asn": strconv.FormatInt(c.asn, 10)}}
	}
	share := float64(c.requests) / float64(max(total, 1))
	// No share of the domain's requests: the candidate is chosen by its pace, not the site's size.
	detail := []string{addrs, "no human seen there in the " + rangeL, blockPace(c, days)}
	if c.clients > 0 {
		detail = append(detail, blockClient(c))
	}
	return insight.Fact{ID: c.id(), Kind: "automation", Figure: num(float64(c.requests)), Unit: "requests from",
		Text: blockText(c, name), Detail: detail,
		Parts: blockParts(c), Score: 700 + share*100, Target: target, Value: float64(c.requests), Share: share}
}

// rangeLabel names a range as its comparison's label does: "last 7 d", "last 24 h", "last 12 mo".
func rangeLabel(rng string) string {
	if rng == "12mo" {
		return "last 12 mo"
	}
	return "last " + strings.Replace(strings.Replace(rng, "h", " h", 1), "d", " d", 1)
}

// blockSet is what the block candidates emitted cover, for the spikes they make redundant.
type blockSet struct {
	cands []blockCand
	asn   map[string]int64 // the range's address keys' networks
}

// blockOwnWindow says whether a range's block candidates cover its own closed part (24h, 7d, 30d), as its spikes
// do; a longer range's cover only the 30d view's days, so they take none of its spikes.
func blockOwnWindow(rng string) bool { return rng == "24h" || rng == "7d" || rng == "30d" }

// blockWindow is the window block candidates are looked for in, and its label: the range's closed part for 24h, 7d
// and 30d; for a longer range the 30d view's (blocking advice is about recent traffic, and the actors of a quarter
// or a year are too heavy a read per Noteworthy load), so switching to it loses no candidate.
func blockWindow(q *query) (window, string) {
	if blockOwnWindow(q.rng) {
		return closedPart(q.p.win), rangeLabel(q.rng)
	}
	rng := strconv.Itoa(blockWindowDays) + "d"
	return closedPart(newPeriod(rng, "", q.p.Now, q.loc).win), rangeLabel(rng)
}

// blockCandidates adds the block candidates over blockWindow and returns them. Every class but unknown automated is
// left alone, and any key a person used, in the window or since, rules out its address, block and network. A key is
// a suspect only when unknown automated over the whole window. None, and the part marked unknown, when a day of the
// window lost its per-address rows (the size cap) or was not read: a human there is no longer seen.
func (s *Server) blockCandidates(ctx context.Context, q *query, add func(insight.Fact)) (blockSet, error) {
	w, label := blockWindow(q)
	if !w.End.After(w.From) {
		return blockSet{}, nil
	}
	days, err := store.AggDaysIn(ctx, s.DB.DB, q.site.ID, ms(w.From)/dayMS, (ms(w.End)-1)/dayMS)
	if err != nil {
		return blockSet{}, err
	}
	for _, d := range days {
		if d.AddrsCut {
			q.unknownPart("blocks")
			return blockSet{}, nil
		}
	}
	pl, err := s.planOf(ctx, q)
	if err != nil {
		return blockSet{}, err
	}
	gaps := pl.gaps
	// Every audience: a person in the block rules it out whatever the page shows.
	all := *q
	all.aud = "all"
	actors, unread, err := s.actorsRead(ctx, &all, w.From, w.End, true)
	if err != nil {
		return blockSet{}, err
	}
	if unread > 0 || pl.gaps > gaps { // part of the range read as nothing: a person there is not seen
		q.unknownPart("blocks")
		return blockSet{}, nil
	}
	humans, err := s.humansSince(ctx, q, w.End)
	if err != nil {
		return blockSet{}, err
	}
	set := blockSet{asn: map[string]int64{}}
	keys := make([]blockKey, 0, len(actors))
	var total int64 // the window's server requests
	for k, a := range actors {
		total += a.requests
		if k == "" {
			continue
		}
		set.asn[k] = a.asn
		keys = append(keys, blockKey{key: k, requests: a.requests, asn: a.asn, ua: a.ua, activeMS: a.activeMS,
			dayMask: a.dayMask, suspect: a.cls == store.ClsUnknown && !a.other && !a.human, human: a.human})
	}
	hosting := func(asn int64) bool {
		_, kind := s.networkName(asn)
		return kind == "hosting"
	}
	keys = withHumans(keys, humans)
	set.cands = blockCands(keys, hosting)
	blockClients(set.cands, keys, clientName)
	for _, c := range set.cands {
		name, _ := s.networkName(c.asn)
		add(blockFact(c, total, name, label, q.rng != "24h"))
	}
	return set, nil
}

// humansSince is the address keys a person used from the closed range's end to now (the open part), a day per
// statement: one of them rules out a candidate holding it as much as one in the range.
func (s *Server) humansSince(ctx context.Context, q *query, from time.Time) ([]humanKey, error) {
	seen := map[string]int{}
	var out []humanKey
	for _, pc := range pieces(from, q.p.Now) {
		if err := s.humansIn(ctx, q, pc[0], pc[1], func(h humanKey) {
			if i, ok := seen[h.key]; ok {
				if out[i].asn == 0 {
					out[i].asn = h.asn
				}
				return
			}
			seen[h.key] = len(out)
			out = append(out, h)
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// humansIn hands fn the address keys a person used in [from, to), one piece.
func (s *Server) humansIn(ctx context.Context, q *query, from, to time.Time, fn func(humanKey)) error {
	rows, err := s.query(ctx, `SELECT ip_key, MAX(asn) FROM event WHERE site_id = ? AND ts >= ? AND ts < ? AND cls = ?
		GROUP BY ip_key`, q.site.ID, ms(from), ms(to), store.ClsHuman)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var h humanKey
		if err := rows.Scan(&h.key, &h.asn); err != nil {
			return err
		}
		fn(h)
	}
	return rows.Err()
}

// covers says whether a candidate names the address key k: the address itself, a prefix holding it, its network.
func (set blockSet) covers(k string) bool {
	return slices.ContainsFunc(set.cands, func(c blockCand) bool { return c.holds(k, set.asn[k]) })
}

// dropCoveredSpikes drops the spikes a block candidate already names: an address it covers, and a network a whole
// network candidate names or whose candidates together hold most (blockCoversNet) of the spike's requests. A network
// spike mostly made of other traffic (a declared crawler in the same network) stands.
func dropCoveredSpikes(facts []insight.Fact, set blockSet) []insight.Fact {
	if len(set.cands) == 0 {
		return facts
	}
	whole := map[string]bool{}
	held := map[string]int64{}
	for _, c := range set.cands {
		k := strconv.FormatInt(c.asn, 10)
		if c.kind == "as" {
			whole[k] = true
		}
		held[k] += c.requests
	}
	covered := func(k string, requests float64) bool {
		return whole[k] || (requests > 0 && float64(held[k]) >= blockCoversNet*requests)
	}
	return slices.DeleteFunc(facts, func(f insight.Fact) bool {
		if k, ok := strings.CutPrefix(f.ID, "spike:addr:"); ok {
			return set.covers(k)
		}
		if k, ok := strings.CutPrefix(f.ID, "spike:net:"); ok {
			return covered(k, f.Value)
		}
		return false
	})
}
