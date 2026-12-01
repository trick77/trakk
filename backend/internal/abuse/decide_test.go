package abuse

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// suspect is a key whose every request is unknown automated.
func suspect(prefix, kind string, requests int64) Key {
	return Key{Prefix: netip.MustParsePrefix(prefix), ASN: 64500, Kind: kind, Requests: requests, Unknown: requests,
		PeakDay: requests, PeakMS: 3_600_000}
}

func announced(k Key, p string) Key {
	k.Announced = netip.MustParsePrefix(p)
	return k
}

// scraping makes k pass alone: 400 unknown requests in an hour of one day.
func scraping(k Key) Key {
	k.PeakDay, k.PeakMS = 400, 3_600_000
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
func spread(kind, ann string) []Key {
	var ks []Key
	for n := range 5 {
		for i := range 20 {
			k := suspect(fmt.Sprintf("2001:db8:%x:%x::/64", n, i<<8), kind, 50)
			ks = append(ks, announced(k, ann))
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
	// Three keys, each in a /56 of its own inside 2001:db8:1::/48, one of them scraping alone.
	apart48 := []Key{
		scraping(suspect("2001:db8:1:100::/64", "hosting", 400)),
		suspect("2001:db8:1:200::/64", "hosting", 100),
		suspect("2001:db8:1:300::/64", "hosting", 100),
	}
	nine24 := func(ann string) []Key {
		var ks []Key
		for n := range 3 {
			for i := range 3 {
				ks = append(ks, announced(suspect(fmt.Sprintf("198.18.%d.%d/32", n, i+1), "hosting", 100), ann))
			}
		}
		return ks
	}
	// mixed is a key that is neither suspect nor protector: unknown share below 1, nobody protecting seen.
	mixed := func(prefix string, requests, unknown int64) Key {
		return Key{Prefix: netip.MustParsePrefix(prefix), ASN: 64500, Kind: "hosting", Requests: requests,
			Unknown: unknown}
	}

	tests := []struct {
		name string
		keys []Key
		skip func(netip.Prefix, int64) bool
		want []string
	}{
		{
			name: "100 hosting keys over 5 /48s list the announced /36",
			keys: spread("hosting", "2001:db8::/36"),
			want: []string{"2001:db8::/36 scraper announced 5000/100/5"},
		},
		{
			name: "isp keys stop at /56, each /56 holds one key and none scrapes alone: nothing",
			keys: spread("isp", "2001:db8::/36"),
			want: []string{},
		},
		{
			name: "3 suspect /64 in one /48 with 300 unknown list the /48",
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
			name: "skip on every wider level leaves only keys that pass alone",
			keys: apart48,
			skip: func(p netip.Prefix, _ int64) bool { return p.Bits() < 64 },
			want: []string{"2001:db8:1:100::/64 scraper addr 400/1/1"},
		},
		{
			name: "three keys apart in a /48 list the /48",
			keys: apart48,
			want: []string{"2001:db8:1::/48 scraper /48 600/3/3"},
		},
		{
			name: "a protector in the /48 blocks it, the scraper is listed alone",
			keys: append(slices.Clone(apart48), Key{Prefix: netip.MustParsePrefix("2001:db8:1:4::/64"),
				Kind: "hosting", Requests: 10, Protects: true}),
			want: []string{"2001:db8:1:100::/64 scraper addr 400/1/1"},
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
				scraping(suspect("2001:db8:1:2::/64", "isp", 400)),
				suspect("2001:db8:1:3::/64", "isp", 100),
			},
			want: []string{"2001:db8:1:2::/64 scraper addr 400/1/1"},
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
			name: "a prober inside the /48 makes it a prober finding without 300 unknown",
			keys: []Key{
				suspect("2001:db8:1:1::/64", "hosting", 10),
				suspect("2001:db8:1:2::/64", "hosting", 10),
				{Prefix: netip.MustParsePrefix("2001:db8:1:3::/64"), Kind: "hosting", Requests: 5,
					Probes: []string{"/.env", "/phpinfo.php"}},
			},
			want: []string{"2001:db8:1::/48 prober /48 25/3/3 /.env,/phpinfo.php"},
		},
		{
			name: "unknown share 0.89 keeps every wider level closed",
			keys: append(slices.Clone(three48), mixed("2001:db8:1:4::/64", 38, 1)),
			want: []string{},
		},
		{
			name: "unknown share 0.90 opens the /48",
			keys: append(slices.Clone(three48), mixed("2001:db8:1:4::/64", 34, 1)),
			want: []string{"2001:db8:1::/48 scraper /48 334/4/3"},
		},
		{
			name: "2 suspect keys under 300 unknown and no prober: nothing",
			keys: []Key{suspect("2001:db8:1:1::/64", "hosting", 100), suspect("2001:db8:1:2::/64", "hosting", 100)},
			want: []string{},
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
			name: "3 v4 isp addresses: only the one scraping alone, as its /32",
			keys: []Key{
				scraping(suspect("198.51.100.1/32", "isp", 400)),
				suspect("198.51.100.2/32", "isp", 100),
				suspect("198.51.100.3/32", "isp", 100),
			},
			want: []string{"198.51.100.1/32 scraper addr 400/1/1"},
		},
		{
			name: "announced /16 over three /24s lists the /16",
			keys: nine24("198.18.0.0/16"),
			want: []string{"198.18.0.0/16 scraper announced 900/9/3"},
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
			keys: spread("hosting", "2001:db8::/31"),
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
				scraping(suspect("2001:db8:9::/64", "isp", 400)),
				scraping(suspect("198.51.100.9/32", "isp", 400)),
				scraping(suspect("192.0.2.1/32", "isp", 400)),
				suspect("2001:db8:1:1::/64", "hosting", 100),
				suspect("2001:db8:1:2::/64", "hosting", 100),
				scraping(suspect("2001:db8:1:3::/64", "hosting", 400)),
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
			got := summary(Decide(tt.keys, tt.skip))
			if !slices.Equal(got, tt.want) {
				t.Errorf("Decide:\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestDecideSkipGetsASN(t *testing.T) {
	var asns []int64
	Decide([]Key{scraping(suspect("198.51.100.1/32", "isp", 400))}, func(_ netip.Prefix, asn int64) bool {
		asns = append(asns, asn)
		return false
	})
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
