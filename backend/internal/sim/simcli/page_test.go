package simcli

import (
	"context"
	"fmt"
	"os"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// pageAsks is what the dashboard page of a website with a feed asks at once (ui/src: Dashboard, Noteworthy,
// Traffic, Visitors, Content, Calls, Experience, Origin, DomainFooter), each with the page's scope.
var pageAsks = []struct {
	endpoint string
	params   map[string]string
}{
	{"overview", nil}, {"classes", nil}, {"watch", nil}, {"noteworthy", nil}, {"status", nil},
	{"list", map[string]string{"dim": "errors", "sort": "volume"}},
	{"list", map[string]string{"dim": "probed", "sort": "volume"}},
	{"list", map[string]string{"dim": "refused", "sort": "volume"}},
	{"list", map[string]string{"dim": "services", "sort": "volume"}},
	{"visitors", map[string]string{"limit": "7"}},
	{"list", map[string]string{"dim": "pages", "sort": "volume"}},
	{"list", map[string]string{"dim": "events", "sort": "volume"}},
	{"list", map[string]string{"dim": "referrers", "sort": "volume"}},
	{"list", map[string]string{"dim": "networks", "sort": "volume"}},
	{"list", map[string]string{"dim": "endpoints", "sort": "volume"}},
	{"list", map[string]string{"dim": "failures", "sort": "volume"}},
	{"experience", nil},
	{"list", map[string]string{"dim": "countries", "sort": "volume", "limit": "300"}},
	{"clients", nil}, {"domain", nil},
}

// TestPageTimes times the dashboard page per range: every ask at once, as the browser sends them, over a history of
// BACKEND_BENCH_DAYS days (default 400) at BACKEND_BENCH_SCALE (default 1). A measurement, not a check: it runs only
// when BACKEND_BENCH_PAGE is set; BACKEND_BENCH_PROFILE names a file prefix for a CPU profile per range.
func TestPageTimes(t *testing.T) {
	if os.Getenv("BACKEND_BENCH_PAGE") == "" {
		t.Skip("a measurement: set BACKEND_BENCH_PAGE")
	}
	days, scale := 400, 1.0
	if v, err := strconv.Atoi(os.Getenv("BACKEND_BENCH_DAYS")); err == nil {
		days = v
	}
	if v, err := strconv.ParseFloat(os.Getenv("BACKEND_BENCH_SCALE"), 64); err == nil {
		scale = v
	}
	start := time.Now()
	st, w := seededHistory(t, 7, scale, days, "")
	ctx := context.Background()
	if err := buildAggregates(ctx, st, w); err != nil {
		t.Fatal(err)
	}
	t.Logf("history: %d days at scale %v in %v", days, scale, time.Since(start).Round(time.Second))
	d, err := NewDashboard(ctx, st, w)
	if err != nil {
		t.Fatal(err)
	}
	site := w.Sites[0].Domain
	for _, rng := range []string{"24h", "7d", "30d", "90d", "12mo"} {
		var prof *os.File
		if p := os.Getenv("BACKEND_BENCH_PROFILE"); p != "" {
			if prof, err = os.Create(p + "-" + rng + ".pprof"); err != nil {
				t.Fatal(err)
			}
			if err := pprof.StartCPUProfile(prof); err != nil {
				_ = prof.Close()
				t.Fatal(err)
			}
		}
		// Twice: the first load warms what a server holds; the second is what a range switch back costs.
		for _, run := range []string{"first", "again"} {
			took := make([]time.Duration, len(pageAsks))
			var wg sync.WaitGroup
			t0 := time.Now()
			for i, a := range pageAsks {
				wg.Go(func() {
					p := map[string]string{"site": site, "range": rng, "tz": "Europe/Zurich", "aud": "all", "cmp": "prev"}
					for k, v := range a.params {
						p[k] = v
					}
					s := time.Now()
					code, body := d.Get(ctx, a.endpoint, p)
					took[i] = time.Since(s)
					if code != 200 {
						t.Errorf("%s %v: %d %s", a.endpoint, a.params, code, body)
					}
				})
			}
			wg.Wait()
			page := time.Since(t0)
			order := make([]int, len(pageAsks))
			for i := range order {
				order[i] = i
			}
			slices.SortFunc(order, func(a, b int) int { return int(took[b] - took[a]) })
			var top []string
			for _, i := range order[:5] {
				top = append(top, fmt.Sprintf("%s%s %v", pageAsks[i].endpoint, dimOf(pageAsks[i].params),
					took[i].Round(time.Millisecond)))
			}
			t.Logf("%-4s %-5s page %8v  slowest: %s", rng, run, page.Round(time.Millisecond), strings.Join(top, ", "))
		}
		if prof != nil {
			pprof.StopCPUProfile()
			if err := prof.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func dimOf(p map[string]string) string {
	if p["dim"] == "" {
		return ""
	}
	return "/" + p["dim"]
}
