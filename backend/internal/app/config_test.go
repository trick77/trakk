package app

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func lookup(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

func TestLoadConfig_Defaults(t *testing.T) {
	cfg, err := LoadConfig(lookup(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TrustedHops != 1 {
		t.Errorf("trusted hops default %d, want 1 (the compose file's Traefik)", cfg.TrustedHops)
	}
	if cfg.Addr != ":8080" || cfg.DataDir != "/data" || cfg.ConfDir != "/conf" || cfg.SitesFile != "/conf/sites.json" ||
		cfg.NotifyFile != "/conf/notify.json" || cfg.RetentionMonths != 25 ||
		cfg.RawRetentionDays != 90 || cfg.MaxDBMB != 20480 || cfg.LLMModel != "mimo-v2.6-flash" || cfg.LLMDailyCalls != 200 || cfg.OIDCConfigured() ||
		cfg.Secure() || cfg.AuthDisabled {
		t.Errorf("cfg = %+v", cfg)
	}
}

func TestLoadConfig_FromEnv(t *testing.T) {
	cfg, err := LoadConfig(lookup(map[string]string{
		"BACKEND_ADDR":               "127.0.0.1:9090",
		"BACKEND_DATA_DIR":           "/var/lib/trakk",
		"BACKEND_CONF_DIR":           "/etc/trakk",
		"BACKEND_LOG_LEVEL":          "debug",
		"PUBLIC_FQDN":                "trakk.example.com",
		"BACKEND_OIDC_ISSUER":        "https://auth.example.com",
		"BACKEND_OIDC_CLIENT_ID":     "trakk",
		"BACKEND_OIDC_CLIENT_SECRET": "s",
		"BACKEND_OIDC_ADMIN_GROUP":   "trakk-admins",
		"BACKEND_SESSION_SECRET":     strings.Repeat("x", 32),
		"BACKEND_RETENTION_MONTHS":   "13",
		"BACKEND_RAW_RETENTION_DAYS": "15",
		"BACKEND_TRUSTED_HOPS":       "0",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDCRedirectURL != "https://trakk.example.com/api/auth/callback" || !cfg.Secure() || !cfg.OIDCConfigured() ||
		cfg.SitesFile != "/etc/trakk/sites.json" || cfg.RetentionMonths != 13 || cfg.RawRetentionDays != 15 ||
		cfg.TrustedHops != 0 {
		t.Errorf("cfg = %+v", cfg)
	}
}

// The default sites file falls back to the data directory's while only that one exists; a set one never does.
func TestSitesPath(t *testing.T) {
	data, conf := t.TempDir(), t.TempDir()
	load := func(vars map[string]string) Config {
		t.Helper()
		cfg, err := LoadConfig(lookup(vars))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	dirs := map[string]string{"BACKEND_DATA_DIR": data, "BACKEND_CONF_DIR": conf}
	want := filepath.Join(conf, "sites.json")
	if p, legacy := load(dirs).SitesPath(); p != want || legacy {
		t.Errorf("neither exists: %s %v", p, legacy)
	}
	old := filepath.Join(data, "sites.json")
	if err := os.WriteFile(old, []byte(`{"sites":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, legacy := load(dirs).SitesPath(); p != old || !legacy {
		t.Errorf("only the data one: %s %v", p, legacy)
	}
	set := map[string]string{"BACKEND_DATA_DIR": data, "BACKEND_SITES_FILE": filepath.Join(conf, "other.json")}
	if p, legacy := load(set).SitesPath(); p != set["BACKEND_SITES_FILE"] || legacy {
		t.Errorf("set: %s %v", p, legacy)
	}
	if err := os.WriteFile(want, []byte(`{"sites":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, legacy := load(dirs).SitesPath(); p != want || legacy {
		t.Errorf("both exist: %s %v", p, legacy)
	}
}

func TestLoadConfig_Faults(t *testing.T) {
	for name, vars := range map[string]map[string]string{
		"level":       {"BACKEND_LOG_LEVEL": "loud"},
		"retention":   {"BACKEND_RETENTION_MONTHS": "0"},
		"raw days":    {"BACKEND_RAW_RETENTION_DAYS": "14"},
		"raw days 0":  {"BACKEND_RAW_RETENTION_DAYS": "0"},
		"raw words":   {"BACKEND_RAW_RETENTION_DAYS": "ninety"},
		"negative":    {"BACKEND_MAX_DB_MB": "-1"},
		"secret":      {"BACKEND_SESSION_SECRET": "short"},
		"half oidc":   {"BACKEND_OIDC_ISSUER": "https://auth.example.com"},
		"auth off":    {"BACKEND_AUTH_DISABLED": "true", "PUBLIC_FQDN": "trakk.example.com"},
		"not a bool":  {"BACKEND_AUTH_DISABLED": "maybe"},
		"not numeric": {"BACKEND_LLM_DAILY_CALLS": "many"},
		"no sign-in":  {"PUBLIC_FQDN": "trakk.example.com"},
		"short token": {"BACKEND_ADMIN_TOKEN": strings.Repeat("t", MinAdminTokenBytes-1)},
		"long token":  {"BACKEND_ADMIN_TOKEN": strings.Repeat("t", MaxAdminTokenBytes+1)},
		"hops":        {"BACKEND_TRUSTED_HOPS": "-1"},
		"many hops":   {"BACKEND_TRUSTED_HOPS": "9"},
		"key short":   {"BACKEND_ABUSERS_KEY_SHA256": strings.Repeat("a", 63)},
		"key upper":   {"BACKEND_ABUSERS_KEY_SHA256": strings.Repeat("A", 64)},
		"key not hex": {"BACKEND_ABUSERS_KEY_SHA256": strings.Repeat("g", 64)},
		"never bad":   {"BACKEND_ABUSERS_NEVER": "192.0.2.0/24, example.com"},
		"enforce":     {"BACKEND_ABUSERS_ENFORCE": "maybe"},
		"too many 0":  {"BACKEND_ABUSERS_TOO_MANY": "0"},
	} {
		if _, err := LoadConfig(lookup(vars)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, err := LoadConfig(lookup(map[string]string{"PUBLIC_FQDN": "trakk.example.com"}))
	if err == nil || !strings.Contains(err.Error(), "no sign-in is configured") {
		t.Errorf("production without sign-in: %v", err)
	}
	// The admin token alone is a sign-in.
	if cfg, err := LoadConfig(lookup(map[string]string{"PUBLIC_FQDN": "trakk.example.com",
		"BACKEND_ADMIN_TOKEN": strings.Repeat("t", MinAdminTokenBytes)})); err != nil || !cfg.TokenConfigured() {
		t.Errorf("production with a token: %v", err)
	}
	if cfg, err := LoadConfig(lookup(map[string]string{"BACKEND_AUTH_DISABLED": "true"})); err != nil || !cfg.AuthDisabled {
		t.Errorf("local auth off: %v", err)
	}

	// PUBLIC_FQDN is a bare host: anything else would start and break the OIDC redirect and the alerts' links. A port
	// is part of where the service is reached.
	token := strings.Repeat("t", MinAdminTokenBytes)
	for _, v := range []string{"https://trakk.example.com", "trakk.example.com/dashboard", "trakk .example.com"} {
		_, err := LoadConfig(lookup(map[string]string{"PUBLIC_FQDN": v, "BACKEND_ADMIN_TOKEN": token}))
		if err == nil || !strings.Contains(err.Error(), "PUBLIC_FQDN is a host name only") {
			t.Errorf("%q: %v", v, err)
		}
	}
	cfg, err := LoadConfig(lookup(map[string]string{"PUBLIC_FQDN": "trakk.example.com:8443", "BACKEND_ADMIN_TOKEN": token}))
	if err != nil || cfg.OIDCRedirectURL != "https://trakk.example.com:8443/api/auth/callback" {
		t.Errorf("host with a port: %q, %v", cfg.OIDCRedirectURL, err)
	}
}

// The abusers list: shadow mode and the address lookup by default; the never ranges as prefixes, a bare address as
// its host prefix.
func TestLoadConfig_Abusers(t *testing.T) {
	cfg, err := LoadConfig(lookup(nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AbusersKeys) != 0 || cfg.AbusersEnforce || !cfg.AbusersSelfLookup || len(cfg.AbusersNever) != 0 ||
		cfg.AbusersTooMany != 20 {
		t.Errorf("defaults %+v", cfg)
	}
	key := strings.Repeat("0123456789abcdef", 4)
	other := strings.Repeat("fedcba9876543210", 4)
	cfg, err = LoadConfig(lookup(map[string]string{"BACKEND_ABUSERS_KEY_SHA256": key + ", " + other + "," + key,
		"BACKEND_ABUSERS_ENFORCE": "true", "BACKEND_ABUSERS_SELF_LOOKUP": "false", "BACKEND_ABUSERS_TOO_MANY": "5",
		"BACKEND_ABUSERS_NEVER": "192.0.2.0/24, 198.51.100.7, 2001:db8::1, 2001:db8:1::/48, 203.0.113.9/24"}))
	if err != nil {
		t.Fatal(err)
	}
	var never []string
	for _, p := range cfg.AbusersNever {
		never = append(never, p.String())
	}
	if strings.Join(cfg.AbusersKeys, " ") != key+" "+other || !cfg.AbusersEnforce || cfg.AbusersSelfLookup ||
		cfg.AbusersTooMany != 5 ||
		strings.Join(never, " ") != "192.0.2.0/24 198.51.100.7/32 2001:db8::1/128 2001:db8:1::/48 203.0.113.0/24" {
		t.Errorf("cfg %+v, never %v", cfg, never)
	}
	// One bad entry refuses the list and is named by its first characters only: a key pasted by mistake never
	// reaches the log whole.
	bad := "s3cretkeyvalue-pasted-by-mistake"
	_, err = LoadConfig(lookup(map[string]string{"BACKEND_ABUSERS_KEY_SHA256": key + "," + bad}))
	if err == nil || !strings.Contains(err.Error(), `"s3cretke"`) || strings.Contains(err.Error(), bad) {
		t.Errorf("bad entry: %v", err)
	}
}

// The API keys: none by default, each hash once, a bad one refused and named by its first characters only; one the
// abusers list takes too refuses the start, naming both variables.
func TestLoadConfig_APIKeys(t *testing.T) {
	if cfg, err := LoadConfig(lookup(nil)); err != nil || len(cfg.APIKeys) != 0 {
		t.Errorf("default %v, %v", cfg.APIKeys, err)
	}
	key := strings.Repeat("0123456789abcdef", 4)
	other := strings.Repeat("fedcba9876543210", 4)
	cfg, err := LoadConfig(lookup(map[string]string{"BACKEND_API_KEY_SHA256": key + ", " + other + "," + key,
		"BACKEND_ABUSERS_KEY_SHA256": strings.Repeat("a", 64)}))
	if err != nil || strings.Join(cfg.APIKeys, " ") != key+" "+other {
		t.Errorf("keys %v, %v", cfg.APIKeys, err)
	}
	for name, bad := range map[string]string{"short": strings.Repeat("a", 63), "upper": strings.Repeat("A", 64),
		"not hex": strings.Repeat("g", 64), "a key": "s3cretkeyvalue-pasted-by-mistake"} {
		_, err := LoadConfig(lookup(map[string]string{"BACKEND_API_KEY_SHA256": key + "," + bad}))
		if err == nil || !strings.Contains(err.Error(), `BACKEND_API_KEY_SHA256: "`+bad[:8]+`"`) ||
			strings.Contains(err.Error(), bad) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = LoadConfig(lookup(map[string]string{"BACKEND_API_KEY_SHA256": other + "," + key,
		"BACKEND_ABUSERS_KEY_SHA256": key}))
	if err == nil || !strings.Contains(err.Error(), "BACKEND_API_KEY_SHA256") ||
		!strings.Contains(err.Error(), "BACKEND_ABUSERS_KEY_SHA256") || !strings.Contains(err.Error(), `"01234567"`) ||
		strings.Contains(err.Error(), key) {
		t.Errorf("in both lists: %v", err)
	}
}

// TestEnvExample keeps .env.example complete: every variable the config reads, and llmwire's key, has a line.
func TestEnvExample(t *testing.T) {
	read := map[string]bool{}
	_, _ = LoadConfig(func(k string) string { read[k] = true; return "" })
	b, err := os.ReadFile(filepath.Join("..", "..", "..", ".env.example"))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^#?\s*([A-Z][A-Z0-9_]+)=`).FindAllStringSubmatch(string(b), -1) {
		listed[m[1]] = true
	}
	var missing []string
	for k := range read {
		if !listed[k] {
			missing = append(missing, k)
		}
	}
	for _, k := range []string{"LLMWIRE_MIMO_API_KEY"} {
		if !listed[k] {
			missing = append(missing, k)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf(".env.example lacks %v", missing)
	}
}
