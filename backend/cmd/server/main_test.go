package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/trakk/backend/internal/abuse"
	"github.com/trick77/trakk/backend/internal/app"
	"github.com/trick77/trakk/backend/internal/sites"
)

// A product's feed key never reads the dashboard: its hash among the API keys is refused, naming both places and
// never the whole hash.
func TestAPIKeyIsFeedKey(t *testing.T) {
	_, api := newFeedKey()
	_, feed := newFeedKey()
	cs := []sites.Config{{Domain: "nofeed.example.com"}, {Domain: "shop.example.com", FeedKeySHA256: feed}}
	for _, keys := range [][]string{nil, {api}} {
		if err := apiKeyIsFeedKey(keys, cs); err != nil {
			t.Errorf("no clash with %d API keys: %v", len(keys), err)
		}
	}
	check := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: clash accepted", name)
		}
		msg := err.Error()
		for _, want := range []string{"BACKEND_API_KEY_SHA256", "shop.example.com", "feed_key_sha256", `"` + feed[:8] + `"`} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: %q does not name %s", name, msg, want)
			}
		}
		if strings.Contains(msg, feed[:9]) || strings.Contains(msg, "nofeed.example.com") {
			t.Errorf("%s: %q holds more than the hash's start or names a site without a clash", name, msg)
		}
	}
	check("function", apiKeyIsFeedKey([]string{api, feed}, cs))

	// The start refuses it before the store is touched (nil here), the file's hash in upper case included.
	path := filepath.Join(t.TempDir(), "sites.json")
	file := `{"sites":[{"domain":"shop.example.com","feed_key_sha256":"` + strings.ToUpper(feed) + `"}]}`
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadSites(t.Context(), app.Config{SitesFile: path, APIKeys: []string{feed}}, nil)
	check("start", err)
}

// The config's BACKEND_ABUSERS_TOO_MANY default is the decider's: app does not import abuse (store and the rest with
// it), so the two literals are held equal here.
func TestAbusersTooManyDefault(t *testing.T) {
	cfg, err := app.LoadConfig(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AbusersTooMany != abuse.DefaultTooMany {
		t.Errorf("config default %d, abuse.DefaultTooMany %d", cfg.AbusersTooMany, abuse.DefaultTooMany)
	}
}

// The shutdown fits compose.yaml's stop_grace_period: past it Docker kills the process and the writer's tail and
// the last counters are lost.
func TestShutdownBudget(t *testing.T) {
	b, err := os.ReadFile("../../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s+stop_grace_period:\s*(\S+)`).FindSubmatch(b)
	if m == nil {
		t.Fatal("compose.yaml sets no stop_grace_period: Docker's 10 s default is shorter than the shutdown")
	}
	grace, err := time.ParseDuration(string(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	if shutdownBudget >= grace || grace-shutdownBudget < 2*time.Second {
		t.Errorf("shutdown budget %v, stop_grace_period %v: no margin", shutdownBudget, grace)
	}
}

// The simulator's modes are development only: never together, never with a public host.
func TestStartMode(t *testing.T) {
	pub := app.Config{PublicFQDN: "trakk.example.com"}
	for _, c := range []struct {
		cfg      app.Config
		simulate bool
		demo     int
		want     runMode
		ok       bool
	}{
		{app.Config{}, false, 0, normalRun, true}, {pub, false, 0, normalRun, true},
		{app.Config{}, true, 0, simRun, true}, {app.Config{}, false, 30, demoRun, true},
		{app.Config{}, true, 30, normalRun, false}, {app.Config{}, false, -1, normalRun, false},
		{pub, true, 0, simRun, false}, {pub, false, 30, demoRun, false},
	} {
		m, err := startMode(c.cfg, c.simulate, c.demo)
		if (err == nil) != c.ok || (c.ok && m != c.want) {
			t.Errorf("sim %v demo %d public %q: %v, %v", c.simulate, c.demo, c.cfg.PublicFQDN, m, err)
		}
	}
}

// A bound port logs started, a taken one returns its error and logs none.
func TestListen(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	taken := httptest.NewServer(nil)
	t.Cleanup(taken.Close)
	// Ended already: a server that binds shuts down at once.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := listen(ctx, httpx.NewServer(taken.Listener.Addr().String(), nil), 2)
	if !errors.Is(err, syscall.EADDRINUSE) || logs.Len() != 0 {
		t.Errorf("taken port: err %v, log %q", err, logs.String())
	}
	err = listen(ctx, httpx.NewServer("127.0.0.1:0", nil), 2)
	if err != nil || !strings.Contains(logs.String(), "msg=started listen_addr=127.0.0.1:0 sites=2") {
		t.Errorf("free port: err %v, log %q", err, logs.String())
	}
}

func TestStopWithin(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { <-ctx.Done() })
	if !stopWithin(cancel, &wg, time.Second) {
		t.Error("work that stops on cancel reported stuck")
	}
	release := make(chan struct{})
	wg.Go(func() { <-release })
	if stopWithin(func() {}, &wg, 20*time.Millisecond) {
		t.Error("stuck work reported stopped")
	}
	close(release)
	wg.Wait()
}

// -new-abusers-key prints the URL with the real key and host, ready to paste; without a host it spells the URL out
// around the real key, never with a placeholder.
func TestAbusersKeyText(t *testing.T) {
	key, hash := newFeedKey()
	want := "nftables-blacklist BLACKLISTS entry: https://trakk:" + key + "@trakk.example.com/api/abusers\n" +
		"add to BACKEND_ABUSERS_KEY_SHA256 (comma-separated, one per host): " + hash + "\n"
	if got := abusersKeyText(key, hash, "trakk.example.com"); got != want {
		t.Errorf("with host:\n%s\nwant\n%s", got, want)
	}
	want = "PUBLIC_FQDN is not set: the URL is https://trakk:" + key +
		"@ followed by this host's name and /api/abusers\n" +
		"add to BACKEND_ABUSERS_KEY_SHA256 (comma-separated, one per host): " + hash + "\n"
	if got := abusersKeyText(key, hash, ""); got != want {
		t.Errorf("without host:\n%s\nwant\n%s", got, want)
	}
}

// -new-api-key prints the key, a curl line with the real key and host, and the hash; without a host the line names
// the variable and says so.
func TestAPIKeyText(t *testing.T) {
	key, hash := newFeedKey()
	want := "key (read-only, GET /api/dash/* as Bearer): " + key + "\n" +
		"try it: curl -H \"Authorization: Bearer " + key + "\" https://trakk.example.com/api/dash/sites\n" +
		"add to BACKEND_API_KEY_SHA256 (comma-separated): " + hash + "\n"
	if got := apiKeyText(key, hash, "trakk.example.com"); got != want {
		t.Errorf("with host:\n%s\nwant\n%s", got, want)
	}
	want = "key (read-only, GET /api/dash/* as Bearer): " + key + "\n" +
		"try it (PUBLIC_FQDN is not set: put this host's name in its place): " +
		"curl -H \"Authorization: Bearer " + key + "\" https://<PUBLIC_FQDN>/api/dash/sites\n" +
		"add to BACKEND_API_KEY_SHA256 (comma-separated): " + hash + "\n"
	if got := apiKeyText(key, hash, ""); got != want {
		t.Errorf("without host:\n%s\nwant\n%s", got, want)
	}
}
