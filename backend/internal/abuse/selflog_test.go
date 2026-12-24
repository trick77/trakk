package abuse

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/trick77/trakk/backend/internal/store"
)

// An address that changes hands between this host and a site, and a site's address in another network, are each said.
func TestSelf_ChangesOfOwner(t *testing.T) {
	var buf bytes.Buffer
	s := NewSelf(SelfOptions{Log: slog.New(slog.NewTextHandler(&buf, nil)), AllowDocs: true})
	refresh := func(rows ...store.SelfAddr) {
		buf.Reset()
		s.logChanges(nil, byAddr(rows), rows)
	}
	own := store.SelfAddr{Addr: "203.0.113.9", Source: "lookup"}
	refresh(own, store.SelfAddr{Addr: "192.0.2.80", Source: "dns"},
		store.SelfAddr{Addr: "192.0.2.81", Source: "dns", Host: "example.org"},
		store.SelfAddr{Addr: "192.0.2.82", Source: "dns", Host: "example.net", ASN: 64500})
	refresh(own, store.SelfAddr{Addr: "192.0.2.80", Source: "dns", Host: "example.com"},
		store.SelfAddr{Addr: "192.0.2.81", Source: "dns"},
		store.SelfAddr{Addr: "192.0.2.82", Source: "dns", Host: "example.net", ASN: 64501})
	for _, l := range []string{
		`msg="address now a site's" addr=192.0.2.80 host=example.com`,
		`msg="address now this host's" addr=192.0.2.81 host=example.org`,
		`msg="site address moved network" addr=192.0.2.82 asn_was=64500 asn=64501 host=example.net`,
	} {
		if !strings.Contains(buf.String(), l) {
			t.Errorf("missing %q in:\n%s", l, buf.String())
		}
	}
	if n := strings.Count(buf.String(), "\n"); n != 3 {
		t.Errorf("%d lines, want 3:\n%s", n, buf.String())
	}
}
