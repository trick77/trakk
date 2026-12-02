package dash

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/trick77/trakk/backend/internal/abuse"
	"github.com/trick77/trakk/backend/internal/store"
)

// GET /api/dash/abusers: the wire contract. Live rows IPv4 first, a never-covered one still shown and marked, the
// latest 50 expired ones newest first, the fetchers and the own addresses; enabled false and no_self without a never-list.
func TestAbusersEndpoint(t *testing.T) {
	r := newRig(t, 0, 0, nil)
	ctx := t.Context()
	at := rigEnd.Add(-time.Hour)
	rows := []store.Abuser{
		{Prefix: "2001:db8:5::/64", ASN: 64501, Rule: "prober", Strikes: 2, DecidedAt: at, ServedAt: at,
			UntilAt:  at.Add(14 * 24 * time.Hour),
			Evidence: `{"requests":40,"keys":1,"children":0,"probes":["/.env","/.git/config"],"level":"key"}`},
		{Prefix: "203.0.113.0/24", ASN: 64500, Rule: "scraper", Strikes: 1, DecidedAt: at,
			Evidence: `{"requests":900,"keys":4,"children":3,"level":"/24","share":0.95,` +
				`"sites":["a.example.com","b.example.com"],"wider":"floor","wider_prefix":"203.0.0.0/15",` +
				`"too_many":120,"not_found":45,"last_seen":` + fmt.Sprint(at.Add(-time.Minute).UnixMilli()) + `}`},
		{Prefix: "198.51.100.9/32", ASN: 64502, Rule: "scraper", Strikes: 1, DecidedAt: at, Evidence: `{}`},
	}
	for i := range 52 {
		rows = append(rows, store.Abuser{Prefix: fmt.Sprintf("192.0.2.%d/32", i), ASN: 64500, Rule: "scraper",
			Strikes: 1, Evidence: `{}`, DecidedAt: at.Add(-48 * time.Hour), ServedAt: at.Add(-47 * time.Hour),
			UntilAt: at.Add(-time.Duration(52-i) * time.Minute), ExpiredAt: at.Add(-time.Duration(52-i) * time.Minute)})
	}
	if err := r.s.DB.WriteAbusers(ctx, rows, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.s.DB.NoteAbuserFetch(ctx, "192.0.2.200", "0123abcd", at); err != nil {
		t.Fatal(err)
	}
	if err := r.s.DB.NoteAbuserFetch(ctx, "192.0.2.200", "4567ef01", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := r.s.DB.PutSelfAddrs(ctx, []store.SelfAddr{{Addr: "198.51.100.9", Source: "iface", ASN: 64999,
		Prefix: "198.51.100.0/24", SeenAt: at}, {Addr: "2001:db8:5e00::10", Source: "dns", Host: "example.com",
		SeenAt: at}}); err != nil {
		t.Fatal(err)
	}

	// No never-list: the list is off, served empty.
	code, body := r.get(t, "abusers", nil)
	if code != 200 {
		t.Fatal(code, body)
	}
	if body["enabled"] != false || body["enforce"] != false || body["no_self"] != true {
		t.Errorf("enabled %v, enforce %v, no_self %v", body["enabled"], body["enforce"], body["no_self"])
	}
	if _, ok := body["pass"]; ok {
		t.Errorf("pass without a job: %v", body["pass"])
	}

	r.s.AbusePass = func() (time.Time, bool, string) { return at, false, "read failed" }
	r.s.AbusersEnforce = true
	r.s.AbuseNever = func(ctx context.Context) (*abuse.Never, error) {
		self, err := r.s.DB.SelfAddrs(ctx)
		return abuse.NewNever(abuse.NeverOptions{Self: self, AllowDocs: true}), err
	}
	code, body = r.get(t, "abusers", nil)
	if code != 200 {
		t.Fatal(code, body)
	}
	noNullLists(t, "abusers", body)
	if body["enabled"] != true || body["enforce"] != true || body["no_self"] != false {
		t.Errorf("enabled %v, enforce %v, no_self %v", body["enabled"], body["enforce"], body["no_self"])
	}
	listed := body["listed"].([]any)
	var prefixes []string
	for _, x := range listed {
		prefixes = append(prefixes, x.(map[string]any)["prefix"].(string))
	}
	if fmt.Sprint(prefixes) != "[198.51.100.9/32 203.0.113.0/24 2001:db8:5::/64]" {
		t.Fatalf("listed %v", prefixes)
	}
	own := listed[0].(map[string]any)
	if own["never"] != true {
		t.Errorf("own address's row not marked never: %v", own)
	}
	wide := listed[1].(map[string]any)
	if wide["never"] != nil || wide["asn"] != 64500.0 || wide["network"] != "AS64500" || wide["rule"] != "scraper" ||
		wide["level"] != "/24" || wide["requests"] != 900.0 || wide["keys"] != 4.0 || wide["children"] != 3.0 ||
		len(wide["probes"].([]any)) != 0 || wide["strikes"] != 1.0 || wide["decided_at"] != iso(at) ||
		wide["served_at"] != nil || wide["until_at"] != nil || wide["share"] != 0.95 ||
		fmt.Sprint(wide["sites"]) != "[a.example.com b.example.com]" || wide["wider"] != "floor" ||
		wide["wider_prefix"] != "203.0.0.0/15" || wide["too_many"] != 120.0 || wide["not_found"] != 45.0 ||
		wide["last_seen_at"] != iso(at.Add(-time.Minute)) {
		t.Errorf("unserved row %v", wide)
	}
	if bare := listed[0].(map[string]any); bare["share"] != 0.0 || len(bare["sites"].([]any)) != 0 ||
		bare["wider"] != "" || bare["wider_prefix"] != "" || bare["too_many"] != 0.0 || bare["not_found"] != 0.0 ||
		bare["last_seen_at"] != nil {
		t.Errorf("row without the new evidence %v", bare)
	}
	if _, ok := listed[0].(map[string]any)["last_seen_at"]; !ok {
		t.Errorf("row without last_seen_at: %v", listed[0])
	}
	if p, ok := body["pass"].(map[string]any); !ok || p["at"] != iso(at) || p["complete"] != false ||
		p["error"] != "read failed" {
		t.Errorf("pass %v", body["pass"])
	}
	if _, ok := wide["expired_at"]; ok {
		t.Errorf("live row with expired_at: %v", wide)
	}
	v6 := listed[2].(map[string]any)
	if fmt.Sprint(v6["probes"]) != "[/.env /.git/config]" || v6["served_at"] != iso(at) ||
		v6["until_at"] != iso(at.Add(14*24*time.Hour)) {
		t.Errorf("served row %v", v6)
	}

	expired := body["expired"].([]any)
	if len(expired) != 50 {
		t.Fatalf("expired %d rows, want 50", len(expired))
	}
	first, last := expired[0].(map[string]any), expired[49].(map[string]any)
	if first["prefix"] != "192.0.2.51/32" || first["expired_at"] != iso(at.Add(-time.Minute)) ||
		last["prefix"] != "192.0.2.2/32" {
		t.Errorf("expired first %v, last %v", first, last)
	}

	fetches := body["fetches"].([]any)
	if len(fetches) != 1 {
		t.Fatalf("fetches %v", fetches)
	}
	if f := fetches[0].(map[string]any); f["addr"] != "192.0.2.200" || f["fetches"] != 2.0 ||
		f["key_id"] != "4567ef01" || f["first_at"] != iso(at) || f["last_at"] != iso(at.Add(time.Minute)) {
		t.Errorf("fetch %v", f)
	}
	self := body["self"].([]any)
	if len(self) != 2 {
		t.Fatalf("self %v", self)
	}
	if a := self[0].(map[string]any); a["addr"] != "198.51.100.9" || a["source"] != "iface" || a["host"] != "" ||
		a["asn"] != 64999.0 || a["network"] != "AS64999" || a["prefix"] != "198.51.100.0/24" || a["seen_at"] != iso(at) {
		t.Errorf("self %v", a)
	}
	if a := self[1].(map[string]any); a["addr"] != "2001:db8:5e00::10" || a["source"] != "dns" ||
		a["host"] != "example.com" {
		t.Errorf("site self %v", a)
	}
}

func TestAbusersEndpointEmpty(t *testing.T) {
	r := newRig(t, 0, 0, nil)
	code, body := r.get(t, "abusers", nil)
	if code != 200 {
		t.Fatal(code, body)
	}
	for _, k := range []string{"listed", "expired", "fetches", "self"} {
		if l, ok := body[k].([]any); !ok || len(l) != 0 {
			t.Errorf("%s: %v", k, body[k])
		}
	}
}

func TestAbuseLessCIDR(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"10.0.0.0/8", "::/0", true}, {"::/0", "10.0.0.0/8", false}, {"10.0.0.0/8", "10.0.0.0/16", true},
		{"10.0.0.0/8", "bad", true}, {"bad", "10.0.0.0/8", false},
	} {
		if got := lessCIDR(c.a, c.b); got != c.want {
			t.Errorf("lessCIDR(%s, %s) = %v", c.a, c.b, got)
		}
	}
}
