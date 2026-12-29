package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/ratelimit"
	"github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/secret"

	"github.com/trick77/trakk/backend/internal/apix"
)

// SessionCookie is the session cookie's name. Cookie names never carry the product's name (user): a rename would
// log everyone out.
const SessionCookie = "app_session"

// CookiePrefix names the OIDC flow's transient cookies.
const CookiePrefix = "app_"

// AdminName is the identity of a session logged in with the admin token: whoever held it, not a person.
const AdminName = "admin"

// Login attempts with the admin token pass three throttles, narrow to wide, each spacing its key's attempts and
// queueing up to its wait, refusing past it with the wait (429, Retry-After): per client (an IPv4 address, an IPv6
// /64) tokenGap apart, per network (IPv4 /24, IPv6 /48: one caller holds 65,536 /64s) tokenNetGap apart, and across
// all callers tokenAllGap apart, which bounds a caller with many networks. Worst case 4 guesses a second in all
// (345,600 a day), 2 from one network, 1 from one client. The owner logging in during an attack keeps its own
// client and network queues: only the shared one delays it, queued up to tokenAllWait while the flood leaves it room,
// else refused with a wait under a second.
const (
	tokenGap     = time.Second
	tokenNetGap  = 500 * time.Millisecond
	tokenAllGap  = 250 * time.Millisecond
	tokenMaxWait = 5 * time.Second
	tokenAllWait = 15 * time.Second
)

// APIName is the identity of a request admitted by an API key: whoever held it, not a person.
const APIName = "api"

// Refused API keys wait their turn before the 401, spaced as the admin token's attempts are (at most 4 guesses a
// second in all), in throttles of their own: guessing here delays neither a login nor an abusers fetch. A right
// key passes none.
const (
	apiGap     = time.Second
	apiNetGap  = 500 * time.Millisecond
	apiAllGap  = 250 * time.Millisecond
	apiMaxWait = 5 * time.Second
	apiAllWait = 15 * time.Second
)

// maxTokenBody caps the token form: the longest token with every byte url-encoded as %XX, plus the field name.
const maxTokenBody = 4 * MaxAdminTokenBytes

// Auth is the login: OIDC (kit/auth), the admin token, and the session cookie both issue. Discovery may fail at
// start (the provider down): the collector must not wait for it, so the flow is built in the background and login
// answers 503 until then.
type Auth struct {
	Sessions *auth.Sessions
	Group    string
	// Disabled serves the dashboard to everyone as "dev" (local development only, config refuses it in production).
	Disabled bool
	// OIDCConfigured: the OIDC flow is configured (it may still be discovering). AdminToken: token login, "" off.
	OIDCConfigured bool
	AdminToken     string
	// APIKeyHashes are Config.APIKeys: the keys GuardAPI admits; none refuses every bearer key.
	APIKeyHashes []string
	// TrustedHops is Config.TrustedHops: the token and API key throttles key the caller as apix.ClientAddr reads it.
	TrustedHops int
	oidc        atomic.Pointer[auth.OIDC]
	loginsOnce  sync.Once
	// The token throttles: per client, per network, across all callers (tokenGap and on).
	logins, loginsNet, loginsAll *ratelimit.Throttle
	apiOnce                      sync.Once
	apiTurns                     *apix.Turns // refused API keys (apiGap and on)
}

// HandleMethods is GET /api/auth/methods: which login the card offers, nothing else.
func (a *Auth) HandleMethods(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=60")
	_ = json.NewEncoder(w).Encode(map[string]bool{
		"oidc":  !a.Disabled && (a.OIDCConfigured || a.oidc.Load() != nil),
		"token": !a.Disabled && a.AdminToken != "",
	})
}

// HandleToken is POST /api/auth/token: a form with the admin token, a session of AdminName on a match (204). The
// value is never echoed or logged: a wrong token is often a right one for something else. Attempts are spaced per
// client by kit's Throttle, 429 with Retry-After past its queue.
func (a *Auth) HandleToken(w http.ResponseWriter, r *http.Request) {
	if a.Disabled || a.AdminToken == "" {
		apix.Error(w, http.StatusNotFound, "token login is not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenBody)
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			apix.Error(w, http.StatusRequestEntityTooLarge, "token too long")
			return
		}
		apix.Error(w, http.StatusBadRequest, "unreadable form")
		return
	}
	tok := r.PostFormValue("token")
	switch {
	case tok == "":
		apix.Error(w, http.StatusUnauthorized, "wrong token") // nothing to compare, nothing to space out
		return
	case len(tok) > MaxAdminTokenBytes:
		apix.Error(w, http.StatusRequestEntityTooLarge, "token too long")
		return
	}
	if err := a.tokenTurn(r); err != nil {
		if t, ok := errors.AsType[*ratelimit.ThrottledError](err); ok {
			apix.TooMany(w, t.RetryAfter)
			return
		}
		httpx.MarkInterrupted(w)
		apix.Error(w, http.StatusServiceUnavailable, "login not checked") // the client left while queued
		return
	}
	ip := apix.ClientIP(a.TrustedHops)(r)
	if !secret.Match(tok, a.AdminToken) {
		slog.WarnContext(r.Context(), "admin token login refused", "ip", ip)
		apix.Error(w, http.StatusUnauthorized, "wrong token")
		return
	}
	c := auth.Claims{Subject: AdminName, Name: AdminName}
	if a.Group != "" {
		c.Groups = []string{a.Group}
	}
	if err := a.Sessions.Issue(w, c); err != nil {
		apix.ServerError(w, r, err)
		return
	}
	slog.InfoContext(r.Context(), "admin token login", "ip", ip)
	w.WriteHeader(http.StatusNoContent)
}

// tokenTurn waits r's turn in the token throttles, narrow to wide: a caller refused by its own queue never takes a
// place in the shared one. Keys are always an address or a prefix (apix.ClientKey), never a header's text.
func (a *Auth) tokenTurn(r *http.Request) error {
	a.loginsOnce.Do(func() {
		if a.logins == nil {
			a.logins = ratelimit.NewThrottle(tokenGap, tokenMaxWait)
		}
		if a.loginsNet == nil {
			a.loginsNet = ratelimit.NewThrottle(tokenNetGap, tokenMaxWait)
		}
		if a.loginsAll == nil {
			a.loginsAll = ratelimit.NewThrottle(tokenAllGap, tokenAllWait)
		}
	})
	for _, q := range []struct {
		t   *ratelimit.Throttle
		key string
	}{
		{a.logins, apix.ClientKey(a.TrustedHops, 32, 64)(r)},
		{a.loginsNet, apix.ClientKey(a.TrustedHops, 24, 48)(r)},
		{a.loginsAll, ""},
	} {
		if err := q.t.Wait(r.Context(), q.key); err != nil {
			return err
		}
	}
	return nil
}

// NewAuth builds the login from cfg. The session key derives from the session secret (configured, else made once
// in the data directory) together with the admin token (sessionKey): rotating either ends every session.
func NewAuth(cfg Config) (*Auth, error) {
	key, err := sessionKey(cfg)
	if err != nil {
		return nil, err
	}
	sessions, err := auth.NewSessions(auth.SessionConfig{Name: SessionCookie, Key: key, Secure: cfg.Secure(),
		KeepGroup: cfg.OIDCAdminGroup})
	if err != nil {
		return nil, err
	}
	if !cfg.OIDCConfigured() && !cfg.TokenConfigured() && !cfg.AuthDisabled {
		slog.Warn("neither OIDC nor BACKEND_ADMIN_TOKEN is configured: the dashboard answers 401 until one is")
	}
	if cfg.AuthDisabled {
		slog.Warn("BACKEND_AUTH_DISABLED: the dashboard is open to anyone reaching this port")
	}
	return &Auth{Sessions: sessions, Group: cfg.OIDCAdminGroup, Disabled: cfg.AuthDisabled, TrustedHops: cfg.TrustedHops,
		OIDCConfigured: cfg.OIDCConfigured() && !cfg.AuthDisabled, AdminToken: cfg.AdminToken,
		APIKeyHashes: cfg.APIKeys}, nil
}

// SetOIDC installs the flow (tests, and Discover).
func (a *Auth) SetOIDC(o *auth.OIDC) { a.oidc.Store(o) }

// Discover builds the OIDC flow, retrying every minute until the provider answers or ctx ends.
func (a *Auth) Discover(ctx context.Context, cfg auth.OIDCConfig) {
	for {
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		o, err := auth.NewOIDC(dctx, cfg)
		cancel()
		if err == nil {
			a.SetOIDC(o)
			slog.Info("OIDC provider discovered", "issuer", cfg.Issuer)
			return
		}
		slog.Warn("OIDC discovery failed, login unavailable until it succeeds", logging.Err(err))
		if !run.Sleep(ctx, time.Minute) {
			return
		}
	}
}

// Guard admits a logged-in member of the group: 401 {"detail"} without a session (the UI logs in), 403 with one
// outside the group (logging in again would not help).
func (a *Auth) Guard(next http.Handler) http.Handler {
	if a.Disabled {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(auth.NewContext(r.Context(), auth.Claims{Subject: "dev", Name: "dev"})))
		})
	}
	return a.Sessions.Guard(a.Group,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			apix.Error(w, http.StatusUnauthorized, "not logged in")
		}),
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			apix.Error(w, http.StatusForbidden, "not in the dashboard group")
		}))(next)
}

// GuardAPI is Guard that also admits an API key as a bearer token. A request with one is judged by it alone, never by
// a cookie beside it: a caller with a revoked key learns so. Only a refused one waits its turn, so callers without a
// key never hold up its holder.
func (a *Auth) GuardAPI(next http.Handler) http.Handler {
	guarded := a.Guard(next)
	if a.Disabled {
		return guarded
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, ok := httpx.Bearer(r)
		if !ok {
			guarded.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		if _, ok := apix.MatchKeyHash(a.APIKeyHashes, key); ok {
			next.ServeHTTP(w, r.WithContext(auth.NewContext(ctx, auth.Claims{Subject: APIName, Name: APIName})))
			return
		}
		if err := a.apiTurn(r); err != nil {
			if t, ok := errors.AsType[*ratelimit.ThrottledError](err); ok {
				apix.TooMany(w, t.RetryAfter)
				return
			}
			httpx.MarkInterrupted(w)
			apix.Error(w, http.StatusServiceUnavailable, "key not checked") // the client left while queued
			return
		}
		slog.WarnContext(ctx, "API key refused", "ip", apix.ClientIP(a.TrustedHops)(r))
		w.Header().Set("WWW-Authenticate", "Bearer")
		apix.Error(w, http.StatusUnauthorized, "wrong key")
	})
}

// apiTurn waits r's turn in the API key's throttles.
func (a *Auth) apiTurn(r *http.Request) error {
	a.apiOnce.Do(func() {
		if a.apiTurns == nil {
			a.apiTurns = apix.NewTurns(a.TrustedHops, apiGap, apiNetGap, apiAllGap, apiMaxWait, apiAllWait)
		}
	})
	return a.apiTurns.Wait(r)
}

// HandleMe is GET /api/me.
func (a *Auth) HandleMe(w http.ResponseWriter, r *http.Request) {
	c, _ := auth.FromContext(r.Context())
	name := c.Name
	if name == "" {
		name = c.Username()
	}
	apix.JSON(w, http.StatusOK, map[string]string{"name": name})
}

// HandleLogin starts the provider's flow.
func (a *Auth) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if a.Disabled {
		http.Redirect(w, r, DashboardPath+"/", http.StatusFound)
		return
	}
	o := a.oidc.Load()
	if o == nil {
		apix.Error(w, http.StatusServiceUnavailable, "login is not available")
		return
	}
	o.Start(w, r)
}

// HandleCallback finishes it: a session on success, the no-access page for a proven identity outside the group,
// one generic marker for everything else (the log keeps the reason).
func (a *Auth) HandleCallback(w http.ResponseWriter, r *http.Request) {
	o := a.oidc.Load()
	if o == nil {
		apix.Error(w, http.StatusServiceUnavailable, "login is not available")
		return
	}
	c, err := o.Callback(w, r)
	if errors.Is(err, auth.ErrNotInGroup) {
		slog.WarnContext(r.Context(), "OIDC login refused: not in the dashboard group", "sub", c.Subject,
			"user", c.Username())
		http.Redirect(w, r, DashboardPath+"/?no_access=1", http.StatusFound)
		return
	}
	if err == nil {
		err = a.Sessions.Issue(w, c)
	}
	if err != nil {
		slog.WarnContext(r.Context(), "OIDC callback failed", logging.Err(err))
		http.Redirect(w, r, DashboardPath+"/?auth_error=1", http.StatusFound)
		return
	}
	http.Redirect(w, r, DashboardPath+"/", http.StatusFound)
}

// HandleLogout clears the session and says where to go; the app calls it with fetch, which would follow a redirect.
func (a *Auth) HandleLogout(w http.ResponseWriter, _ *http.Request) {
	a.Sessions.Clear(w)
	apix.JSON(w, http.StatusOK, map[string]string{"redirect_url": DashboardPath + "/?signed_out=1"})
}
