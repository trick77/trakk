package abuse

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// suspect is a key whose every request is unknown automated and that was answered DefaultTooMany 429s on a day.
func suspect(prefix, kind string, requests int64) Key {
	return Key{Prefix: netip.MustParsePrefix(prefix), ASN: 64500, Kind: kind, Requests: requests, Unknown: requests,
		TooMany: DefaultTooMany}
}

// polite is a key whose every request is unknown automated, with a person's handful of 404s and no 429.
func polite(prefix, kind string, requests int64) Key {
	return Key{Prefix: netip.MustParsePrefix(prefix), ASN: 64500, Kind: kind, Requests: requests, Unknown: requests,
		NotFound: 10, NotFoundOf: requests}
}

func announced(k Key, p string) Key {
	k.Announced = netip.MustParsePrefix(p)
	return k
}

// summary is one finding as "prefix rule level requests/keys/children probes".
func summary(fs []Finding) []string {
	out := []string{}
	for _, f := range fs {
		s := fmt.Sprintf("%s %s %s %d/%d/%d", f.Prefix, f.Rule, f.Evidence.Level, f.Evidence.Requests, f.Evidence.Keys,
			f.Evidence.Children)
		if len(f.Evidence.Probes) > 0 {
			s += " " + strings.Join(f.Evidence.Probes, ",")
		}
		out = append(out, s)
	}
	return out
}

// spread is 100 /64 keys over the /48s 2001:db8:0::/48 to 2001:db8:4::/48, each key in a /56 of its own.
func spread(kind, ann string, key func(prefix, kind string, requests int64) Key) []Key {
	var ks []Key
	for n := range 5 {
		for i := range 20 {
			k := key(fmt.Sprintf("2001:db8:%x:%x::/64", n, i<<8), kind, 50)
			ks = append(ks, announced(k, ann))
		}
	}
	return ks
}

// nine24 is three suspect hosting addresses in each of 198.18.0.0/24 to 198.18.2.0/24, announced as ann.
func nine24(ann string) []Key {
	var ks []Key
	for n := range 3 {
		for i := range 3 {
			ks = append(ks, announced(suspect(fmt.Sprintf("198.18.%d.%d/32", n, i+1), "hosting", 100), ann))
		}
	}
	return ks
}

func TestDecide(t *testing.T) {
	three48 := []Key{
		suspect("2001:db8:1:1::/64", "hosting", 100),
		suspect("2001:db8:1:2::/64", "hosting", 100),
		suspect("2001:db8:1:3::/64", "hosting", 100),
	}
	// Three keys, each in a /56 of its own inside 2001:db8:1::/48.
	apart48 := []Key{
		suspect("2001:db8:1:100::/64", "hosting", 400),
		suspect("2001:db8:1:200::/64", "hosting", 100),
		suspect("2001:db8:1:300::/64", "hosting", 100),
	}
	// mixed is a key that is neither suspect nor protector: unknown share below 1, nobody protecting seen.
	mixed := func(prefix string, requests, unknown int64) Key {
		return Key{Prefix: netip.MustParsePrefix(prefix), ASN: 64500, Kind: "hosting", Requests: requests,
			Unknown: unknown}
	}
	// errs is an unknown isp key with the given day's 429s and 404s.
	errs := func(tooMany, notFound, of int64) Key {
		return Key{Prefix: netip.MustParsePrefix("198.51.100.7/32"), ASN: 64500, Kind: "isp", Requests: 1000,
			Unknown: 1000, TooMany: tooMany, NotFound: notFound, NotFoundOf: of}
	}

	tests := []struct {
		name string
		keys []Key
		skip func(netip.Prefix, int64) bool
		want []string
	}{
		{
			name: "a polite unknown crawler is never listed, whatever its volume",
			keys: []Key{polite("198.51.100.7/32", "hosting", 1000)},
			want: []string{},
		},
		{
			name: "100 polite hosting keys over 5 /48s: nothing",
			keys: spread("hosting", "2001:db8::/44", polite),
			want: []string{},
		},
		{
			name: "20 429s on a day list the key",
			keys: []Key{errs(20, 0, 0)},
			want: []string{"198.51.100.7/32 scraper addr 1000/1/1"},
		},
		{
			name: "19 429s do not",
			keys: []Key{errs(19, 0, 0)},
			want: []string{},
		},
		{
			name: "50 404s of 160 list the key",
			keys: []Key{errs(0, 50, 160)},
			want: []string{"198.51.100.7/32 scraper addr 1000/1/1"},
		},
		{
			name: "50 404s of 200 are under the share",
			keys: []Key{errs(0, 50, 200)},
			want: []string{},
		},
		{
			name: "49 404s of 60 are too few",
			keys: []Key{errs(0, 49, 60)},
			want: []string{},
		},
		{
			name: "a human-classed key with 100 429s is not listed",
			keys: []Key{{Prefix: netip.MustParsePrefix("198.51.100.7/32"), Kind: "isp", Requests: 300, Protects: true,
				TooMany: 100}},
			want: []string{},
		},
		{
			name: "an unknown key a person was also seen on, with 100 429s, is not listed",
			keys: []Key{{Prefix: netip.MustParsePrefix("198.51.100.7/32"), Kind: "isp", Requests: 300, Unknown: 300,
				Protects: true, TooMany: 100}},
			want: []string{},
		},
		{
			name: "a prober with a browser's user agent is still listed",
			keys: []Key{{Prefix: netip.MustParsePrefix("198.51.100.7/32"), Kind: "isp", Requests: 300, Protects: true,
				TooMany: 100, Probes: []string{"/.env", "/.git/config"}}},
			want: []string{"198.51.100.7/32 prober addr 300/1/1 /.env,/.git/config"},
		},
		{
			name: "100 hosting keys over 5 /48s list the announced /44",
			keys: spread("hosting", "2001:db8::/44", suspect),
			want: []string{"2001:db8::/44 scraper announced 5000/100/5"},
		},
		{
			name: "announced /36 needs 256 suspect /48s: the 5 /48s",
			keys: spread("hosting", "2001:db8::/36", suspect),
			want: []string{
				"2001:db8::/48 scraper /48 1000/20/20",
				"2001:db8:1::/48 scraper /48 1000/20/20",
				"2001:db8:2::/48 scraper /48 1000/20/20",
				"2001:db8:3::/48 scraper /48 1000/20/20",
				"2001:db8:4::/48 scraper /48 1000/20/20",
			},
		},
		{
			name: "3 suspect /64 in one /48 list the /48",
			keys: three48,
			want: []string{"2001:db8:1::/48 scraper /48 300/3/3"},
		},
		{
			name: "skip on the /48 falls back to the /56 holding all three",
			keys: three48,
			skip: func(p netip.Prefix, _ int64) bool { return p.Bits() == 48 },
			want: []string{"2001:db8:1::/56 scraper /56 300/3/3"},
		},
		{
			name: "skip on every wider level lists each key alone",
			keys: apart48,
			skip: func(p netip.Prefix, _ int64) bool { return p.Bits() < 64 },
			want: []string{
				"2001:db8:1:100::/64 scraper addr 400/1/1",
				"2001:db8:1:200::/64 scraper addr 100/1/1",
				"2001:db8:1:300::/64 scraper addr 100/1/1",
			},
		},
		{
			name: "three keys apart in a /48 list the /48",
			keys: apart48,
			want: []string{"2001:db8:1::/48 scraper /48 600/3/3"},
		},
		{
			name: "a protector in the /48 blocks it, each key is listed alone",
			keys: append(slices.Clone(apart48), Key{Prefix: netip.MustParsePrefix("2001:db8:1:4::/64"),
				Kind: "hosting", Requests: 10, Protects: true}),
			want: []string{
				"2001:db8:1:100::/64 scraper addr 400/1/1",
				"2001:db8:1:200::/64 scraper addr 100/1/1",
				"2001:db8:1:300::/64 scraper addr 100/1/1",
			},
		},
		{
			name: "a prober with protects and 3 requests is listed alone as prober",
			keys: []Key{{Prefix: netip.MustParsePrefix("2001:db8:2:1::/64"), ASN: 64501, Kind: "isp", Requests: 3,
				Protects: true, Probes: []string{"/.git/config", "/.env"}}},
			want: []string{"2001:db8:2:1::/64 prober addr 3/1/1 /.env,/.git/config"},
		},
		{
			name: "a v4 prober is listed as its /32",
			keys: []Key{{Prefix: netip.MustParsePrefix("198.51.100.7/32"), Kind: "hosting", Requests: 2,
				Probes: []string{"/wp-login.php", "/xmlrpc.php"}}},
			want: []string{"198.51.100.7/32 prober addr 2/1/1 /wp-login.php,/xmlrpc.php"},
		},
		{
			name: "a person's 403s on WordPress's own endpoints make no prober, the key protects its /56",
			keys: []Key{
				{Prefix: netip.MustParsePrefix("2001:db8:1:1::/64"), Kind: "isp", Requests: 40, Protects: true,
					Probes: []string{"/wp-admin/admin-ajax.php", "/wp-admin/post.php"}},
				suspect("2001:db8:1:2::/64", "isp", 400),
				suspect("2001:db8:1:3::/64", "isp", 100),
			},
			want: []string{"2001:db8:1:2::/64 scraper addr 400/1/1", "2001:db8:1:3::/64 scraper addr 100/1/1"},
		},
		{
			name: "an unknown key with the same WordPress 403s is a prober",
			keys: []Key{{Prefix: netip.MustParsePrefix("2001:db8:1:1::/64"), Kind: "isp", Requests: 2,
				Probes: []string{"/wp-admin/admin-ajax.php", "/wp-admin/post.php"}}},
			want: []string{"2001:db8:1:1::/64 prober addr 2/1/1 /wp-admin/admin-ajax.php,/wp-admin/post.php"},
		},
		{
			name: "a person's 4xx on /.env and /.git/config is a prober",
			keys: []Key{{Prefix: netip.MustParsePrefix("198.51.100.7/32"), Kind: "isp", Requests: 30, Protects: true,
				Probes: []string{"/.env", "/.git/config"}}},
			want: []string{"198.51.100.7/32 prober addr 30/1/1 /.env,/.git/config"},
		},
		{
			name: "a person's wp-config.php is strong, with one WordPress endpoint still not a prober",
			keys: []Key{{Prefix: netip.MustParsePrefix("198.51.100.7/32"), Kind: "isp", Requests: 30, Protects: true,
				Probes: []string{"/wp-config.php", "/wp-login.php"}}},
			want: []string{},
		},
		{
			name: "one probe path is not a prober",
			keys: []Key{{Prefix: netip.MustParsePrefix("198.51.100.7/32"), Kind: "hosting", Requests: 2,
				Probes: []string{"/.env"}}},
			want: []string{},
		},
		{
			name: "a prober inside the /48 makes it a prober finding",
			keys: []Key{
				suspect("2001:db8:1:1::/64", "hosting", 30),
				suspect("2001:db8:1:2::/64", "hosting", 30),
				{Prefix: netip.MustParsePrefix("2001:db8:1:3::/64"), Kind: "hosting", Requests: 5,
					Probes: []string{"/.env", "/phpinfo.php"}},
			},
			want: []string{"2001:db8:1::/48 prober /48 65/3/3 /.env,/phpinfo.php"},
		},
		{
			name: "unknown share 0.89 keeps every wider level closed",
			keys: append(slices.Clone(three48), mixed("2001:db8:1:4::/64", 38, 1)),
			want: []string{
				"2001:db8:1:1::/64 scraper addr 100/1/1",
				"2001:db8:1:2::/64 scraper addr 100/1/1",
				"2001:db8:1:3::/64 scraper addr 100/1/1",
			},
		},
		{
			name: "unknown share 0.90 opens the /48",
			keys: append(slices.Clone(three48), mixed("2001:db8:1:4::/64", 34, 1)),
			want: []string{"2001:db8:1::/48 scraper /48 334/4/3"},
		},
		{
			name: "2 suspect keys list their /56, the /48 needs 3",
			keys: []Key{suspect("2001:db8:1:1::/64", "hosting", 100), suspect("2001:db8:1:2::/64", "hosting", 100)},
			want: []string{"2001:db8:1::/56 scraper /56 200/2/2"},
		},
		{
			name: "3 v4 hosting addresses in a /24 list the /24",
			keys: []Key{
				suspect("198.51.100.1/32", "hosting", 100),
				suspect("198.51.100.2/32", "hosting", 100),
				suspect("198.51.100.3/32", "hosting", 100),
			},
			want: []string{"198.51.100.0/24 scraper /24 300/3/3"},
		},
		{
			name: "3 v4 isp addresses: each as its /32",
			keys: []Key{
				suspect("198.51.100.1/32", "isp", 400),
				suspect("198.51.100.2/32", "isp", 100),
				suspect("198.51.100.3/32", "isp", 100),
			},
			want: []string{
				"198.51.100.1/32 scraper addr 400/1/1",
				"198.51.100.2/32 scraper addr 100/1/1",
				"198.51.100.3/32 scraper addr 100/1/1",
			},
		},
		{
			name: "announced /16 with three suspect /24s lists the /24s, not the /16",
			keys: nine24("198.18.0.0/16"),
			want: []string{
				"198.18.0.0/24 scraper /24 300/3/3",
				"198.18.1.0/24 scraper /24 300/3/3",
				"198.18.2.0/24 scraper /24 300/3/3",
			},
		},
		{
			name: "announced /20 over three suspect /24s lists the /20",
			keys: nine24("198.18.0.0/20"),
			want: []string{"198.18.0.0/20 scraper announced 900/9/3"},
		},
		{
			name: "announced /15 is wider than /16 and unused: the /24s",
			keys: nine24("198.18.0.0/15"),
			want: []string{
				"198.18.0.0/24 scraper /24 300/3/3",
				"198.18.1.0/24 scraper /24 300/3/3",
				"198.18.2.0/24 scraper /24 300/3/3",
			},
		},
		{
			name: "announced /31 is wider than /32 and unused: the /48s",
			keys: spread("hosting", "2001:db8::/31", suspect),
			want: []string{
				"2001:db8::/48 scraper /48 1000/20/20",
				"2001:db8:1::/48 scraper /48 1000/20/20",
				"2001:db8:2::/48 scraper /48 1000/20/20",
				"2001:db8:3::/48 scraper /48 1000/20/20",
				"2001:db8:4::/48 scraper /48 1000/20/20",
			},
		},
		{
			name: "v4 sorts before v6, both by address, no nesting",
			keys: []Key{
				suspect("2001:db8:9::/64", "isp", 400),
				suspect("198.51.100.9/32", "isp", 400),
				suspect("192.0.2.1/32", "isp", 400),
				suspect("2001:db8:1:1::/64", "hosting", 100),
				suspect("2001:db8:1:2::/64", "hosting", 100),
				suspect("2001:db8:1:3::/64", "hosting", 400),
			},
			want: []string{
				"192.0.2.1/32 scraper addr 400/1/1",
				"198.51.100.9/32 scraper addr 400/1/1",
				"2001:db8:1::/48 scraper /48 600/3/3",
				"2001:db8:9::/64 scraper addr 400/1/1",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := summary(Decide(tt.keys, tt.skip, 0))
			if !slices.Equal(got, tt.want) {
				t.Errorf("Decide:\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestMinChildrenAnnounced(t *testing.T) {
	tests := []struct {
		prefix string
		want   int
	}{
		{"198.18.0.0/16", 16},
		{"198.18.0.0/20", 3},
		{"198.18.0.0/18", 4},
		{"198.18.0.0/23", 3},
		{"2001:db8::/32", 4096},
		{"2001:db8::/40", 16},
		{"2001:db8::/44", 3},
	}
	for _, tt := range tests {
		if got := minChildrenAnnounced(netip.MustParsePrefix(tt.prefix)); got != tt.want {
			t.Errorf("minChildrenAnnounced(%s) = %d, want %d", tt.prefix, got, tt.want)
		}
	}
}

func TestDecideWider(t *testing.T) {
	three48 := []Key{
		suspect("2001:db8:1:1::/64", "hosting", 100),
		suspect("2001:db8:1:2::/64", "hosting", 100),
		suspect("2001:db8:1:3::/64", "hosting", 100),
	}
	scraper := suspect("2001:db8:1:100::/64", "hosting", 400)

	tests := []struct {
		name   string
		keys   []Key
		skip   func(netip.Prefix, int64) bool
		prefix string // the finding checked
		wider  string
		at     string
	}{
		{
			name: "a protector in the /56",
			keys: []Key{scraper, {Prefix: netip.MustParsePrefix("2001:db8:1:101::/64"), Kind: "hosting",
				Requests: 10, Protects: true}},
			prefix: "2001:db8:1:100::/64", wider: WiderPerson, at: "2001:db8:1:100::/56",
		},
		{
			name: "half the /56 not automated",
			keys: []Key{scraper, {Prefix: netip.MustParsePrefix("2001:db8:1:101::/64"), Kind: "hosting",
				Requests: 400}},
			prefix: "2001:db8:1:100::/64", wider: WiderShare, at: "2001:db8:1:100::/56",
		},
		{
			name:   "alone in its /56",
			keys:   []Key{scraper},
			prefix: "2001:db8:1:100::/64", wider: WiderChildren, at: "2001:db8:1:100::/56",
		},
		{
			name:   "three suspect /24s are too few for the announced /16",
			keys:   nine24("198.18.0.0/16"),
			prefix: "198.18.0.0/24", wider: WiderChildren, at: "198.18.0.0/16",
		},
		{
			name:   "the never-list refuses the /48",
			keys:   three48,
			skip:   func(p netip.Prefix, _ int64) bool { return p.Bits() == 48 },
			prefix: "2001:db8:1::/56", wider: WiderNever, at: "2001:db8:1::/48",
		},
		{
			name: "a key of our own network sub-allocated inside refuses the /24",
			keys: []Key{suspect("198.51.100.1/32", "hosting", 400),
				suspect("198.51.100.2/32", "hosting", 100), func() Key {
					k := suspect("198.51.100.3/32", "hosting", 100)
					k.ASN = 64999
					return k
				}()},
			skip:   func(_ netip.Prefix, asn int64) bool { return asn == 64999 },
			prefix: "198.51.100.1/32", wider: WiderNever, at: "198.51.100.0/24",
		},
		{
			name:   "an isp address stops at its /32",
			keys:   []Key{suspect("198.51.100.1/32", "isp", 400)},
			prefix: "198.51.100.1/32", wider: WiderKind, at: "198.51.100.0/24",
		},
		{
			name: "an isp /56 stops short of the /48",
			keys: []Key{suspect("2001:db8:0:1::/64", "isp", 100), suspect("2001:db8:0:2::/64", "isp", 100),
				suspect("2001:db8:0:3::/64", "isp", 100)},
			prefix: "2001:db8::/56", wider: WiderKind, at: "2001:db8::/48",
		},
		{
			name:   "a mixed /24 caps the announced prefix by kind",
			keys:   append(nine24("198.18.0.0/20"), announced(suspect("198.18.3.1/32", "isp", 100), "198.18.0.0/20")),
			prefix: "198.18.0.0/24", wider: WiderKind, at: "198.18.0.0/20",
		},
		{
			name:   "announced /15 is a carrier's aggregate",
			keys:   nine24("198.18.0.0/15"),
			prefix: "198.18.0.0/24", wider: WiderFloor, at: "198.18.0.0/15",
		},
		{
			name:   "announced /20 is the widest",
			keys:   nine24("198.18.0.0/20"),
			prefix: "198.18.0.0/20",
		},
		{
			name: "announced unknown: the /24 is the widest",
			keys: []Key{suspect("198.51.100.1/32", "hosting", 100), suspect("198.51.100.2/32", "hosting", 100),
				suspect("198.51.100.3/32", "hosting", 100)},
			prefix: "198.51.100.0/24",
		},
		{
			name: "announced not wider than the /24",
			keys: []Key{announced(suspect("198.51.100.1/32", "hosting", 100), "198.51.100.0/24"),
				announced(suspect("198.51.100.2/32", "hosting", 100), "198.51.100.0/24"),
				announced(suspect("198.51.100.3/32", "hosting", 100), "198.51.100.0/24")},
			prefix: "198.51.100.0/24", wider: WiderFloor, at: "198.51.100.0/24",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var f *Finding
			fs := Decide(tt.keys, tt.skip, 0)
			for i := range fs {
				if fs[i].Prefix.String() == tt.prefix {
					f = &fs[i]
				}
			}
			if f == nil {
				t.Fatalf("no finding %s in %q", tt.prefix, summary(fs))
			}
			if f.Evidence.Wider != tt.wider || f.Evidence.WiderPrefix != tt.at {
				t.Errorf("wider = %q %q, want %q %q", f.Evidence.Wider, f.Evidence.WiderPrefix, tt.wider, tt.at)
			}
		})
	}
}

func TestDecideShareAndSites(t *testing.T) {
	keys := []Key{
		suspect("2001:db8:1:1::/64", "hosting", 100),
		suspect("2001:db8:1:2::/64", "hosting", 100),
		suspect("2001:db8:1:3::/64", "hosting", 100),
		{Prefix: netip.MustParsePrefix("2001:db8:1:4::/64"), Kind: "hosting", Requests: 34, Unknown: 1, TooMany: 7},
	}
	seen := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	keys[0].LastSeen = seen.Add(-time.Hour)
	keys[1].LastSeen = seen
	keys[2].LastSeen = seen.Add(-2 * time.Hour)
	keys[3].LastSeen = seen.Add(time.Hour) // not a suspect: moves nothing
	keys[0].Sites = []string{"b.example.com", "a.example.com"}
	keys[1].Sites = []string{"a.example.com"}
	keys[2].NotFound, keys[2].NotFoundOf = 60, 100
	for i := range 12 {
		keys[2].Sites = append(keys[2].Sites, fmt.Sprintf("s%02d.example.com", i))
	}
	fs := Decide(keys, nil, 0)
	if len(fs) != 1 {
		t.Fatalf("findings %q", summary(fs))
	}
	ev := fs[0].Evidence
	if ev.LastSeen != seen.UnixMilli() {
		t.Errorf("last seen = %d, want %d", ev.LastSeen, seen.UnixMilli())
	}
	if want := 301.0 / 334; ev.Share != want {
		t.Errorf("share = %v, want %v", ev.Share, want)
	}
	// The suspect keys' errors only: the mixed key's 429s are not summed.
	if ev.TooMany != 3*DefaultTooMany || ev.NotFound != 60 {
		t.Errorf("too many %d, not found %d", ev.TooMany, ev.NotFound)
	}
	want := []string{"a.example.com", "b.example.com", "s00.example.com", "s01.example.com", "s02.example.com",
		"s03.example.com", "s04.example.com", "s05.example.com", "s06.example.com", "s07.example.com"}
	if !slices.Equal(ev.Sites, want) {
		t.Errorf("sites = %q, want %q", ev.Sites, want)
	}

	prober := Decide([]Key{{Prefix: netip.MustParsePrefix("198.51.100.7/32"), Kind: "hosting", Requests: 5,
		Unknown: 0, Protects: true, Probes: []string{"/.env", "/.git/config"}}}, nil, 0)
	if len(prober) != 1 || prober[0].Evidence.Share != 1 {
		t.Errorf("prober share: %+v", prober)
	}
}

// The 429 threshold is the caller's (BACKEND_ABUSERS_TOO_MANY), below 1 the default.
func TestDecideTooMany(t *testing.T) {
	k := suspect("198.51.100.1/32", "isp", 400)
	k.TooMany = 5
	for _, tt := range []struct {
		tooMany int64
		want    int
	}{{5, 1}, {6, 0}, {0, 0}, {-1, 0}} {
		if got := len(Decide([]Key{k}, nil, tt.tooMany)); got != tt.want {
			t.Errorf("threshold %d: %d findings, want %d", tt.tooMany, got, tt.want)
		}
	}
}

func TestDecideSkipGetsASN(t *testing.T) {
	var asns []int64
	Decide([]Key{suspect("198.51.100.1/32", "isp", 400)}, func(_ netip.Prefix, asn int64) bool {
		asns = append(asns, asn)
		return false
	}, 0)
	if !slices.Equal(asns, []int64{64500}) {
		t.Errorf("skip asns = %v", asns)
	}
}

func TestProbePath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/.env", true},
		{"/.ENV", true},
		{"/.env.production", true},
		{"/.environment", false},
		{"/.git/config", true},
		{"/.git", false},
		{"/.aws/credentials", true},
		{"/wp-login.php", true},
		{"/wp-login.php?action=register", true},
		{"/wp-admin/install.php", true},
		{"/wp-admin", false},
		{"/xmlrpc.php", true},
		{"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", true},
		{"/phpMyAdmin/index.php", true},
		{"/server-status", true},
		{"/actuator/health", true},
		{"/cgi-bin/luci", true},
		{"/.DS_Store", true},
		{"/blog/.env", false},
		{"/", false},
		{"/about", false},
		{"/config.php.bak", false},
	}
	for _, tt := range tests {
		if got := ProbePath(tt.path); got != tt.want {
			t.Errorf("ProbePath(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestProbePathTableSorted(t *testing.T) {
	for i := 1; i < len(probes); i++ {
		if probes[i-1].path >= probes[i].path {
			t.Errorf("probes not sorted: %q before %q", probes[i-1].path, probes[i].path)
		}
		if probes[i].path != strings.ToLower(probes[i].path) {
			t.Errorf("probe %q not lower case", probes[i].path)
		}
	}
}
