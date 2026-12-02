package abuse

import (
	"net/netip"

	"github.com/trick77/trakk/backend/internal/refdata"
	"github.com/trick77/trakk/backend/internal/store"
)

// reservedRanges are nftables-blacklist's (update-blacklist.sh) never-listed ranges.
var reservedRanges = prefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
	"192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
	"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001::/32", "2001:2::/48", "2001:db8::/32",
	"2001:10::/28", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
)

// docRanges are the documentation ranges, public under AllowDocs.
var docRanges = prefixes("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "2001:db8::/32")

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, v := range s {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

// Reserved is true when p overlaps a private, reserved, documentation, multicast or loopback range.
func Reserved(p netip.Prefix) bool { return reserved(p, false) }

// reserved is Reserved with the documentation ranges public when allowDocs.
func reserved(p netip.Prefix, allowDocs bool) bool {
	if !p.IsValid() {
		return true
	}
	p = p.Masked()
	a := p.Addr()
	if a.Is4() && p.Bits() < 8 || !a.Is4() && p.Bits() < 16 {
		return true
	}
	for _, r := range reservedRanges {
		if allowDocs && isDoc(r) {
			continue
		}
		if r.Overlaps(p) {
			return true
		}
	}
	u := a.Unmap()
	return u.IsPrivate() || u.IsLoopback() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() ||
		u.IsInterfaceLocalMulticast() || u.IsMulticast() || u.IsUnspecified()
}

func isDoc(r netip.Prefix) bool {
	for _, d := range docRanges {
		if d == r {
			return true
		}
	}
	return false
}

// norm is p masked, an IPv4-mapped prefix as its IPv4 one; invalid stays invalid.
func norm(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return p
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

// hostPrefix is a's /32 or /128.
func hostPrefix(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen())
}

// Never is the set of ranges the list must never touch. An own address covers itself (an IPv6 one its /64), never
// its announced prefix or its AS: abusers come from the same big hosters.
type Never struct {
	ranges    []netip.Prefix
	allowDocs bool
	noSelf    bool
}

// NeverOptions configures NewNever.
type NeverOptions struct {
	Manual []netip.Prefix // BACKEND_ABUSERS_NEVER
	Self   []store.SelfAddr
	Bots   *refdata.Bots
	// AllowDocs is for the simulator only: its world lives in the documentation ranges, which then count as public.
	AllowDocs bool
}

// NewNever builds the never set from o.
func NewNever(o NeverOptions) *Never {
	n := &Never{allowDocs: o.AllowDocs, noSelf: true}
	add := func(p netip.Prefix) {
		if p.IsValid() {
			n.ranges = append(n.ranges, norm(p))
		}
	}
	for _, p := range o.Manual {
		add(p)
	}
	for _, s := range o.Self {
		a, err := netip.ParseAddr(s.Addr)
		if err != nil {
			continue
		}
		a = a.Unmap()
		host := hostPrefix(a)
		add(host)
		if a.Is6() {
			add(netip.PrefixFrom(a, 64).Masked())
		}
		// A fetcher joins the never-list but proves nothing about this host: anyone holding the key can fetch. Nor
		// does a site's address: the site may run on another server.
		if s.Source != "fetcher" && s.Host == "" && !reserved(host, o.AllowDocs) {
			n.noSelf = false
		}
	}
	if o.Bots != nil {
		for _, pr := range o.Bots.Providers {
			if pr == nil {
				continue
			}
			for _, p := range pr.Ranges {
				add(p)
			}
		}
	}
	return n
}

// Blocks is true when listing p would touch a never range: an overlap, not containment, either way.
func (n *Never) Blocks(p netip.Prefix) bool {
	p = norm(p)
	if reserved(p, n.allowDocs) {
		return true
	}
	for _, r := range n.ranges {
		if r.Overlaps(p) {
			return true
		}
	}
	return false
}

// Skip is Blocks as Decide's and Serve's skip: the announcing AS plays no part.
func (n *Never) Skip(p netip.Prefix, _ int64) bool { return n.Blocks(p) }

// NoSelf is true when no public address of this host is known (a fetcher's or a site's does not count): the list is then served
// empty (fail-safe).
func (n *Never) NoSelf() bool { return n.noSelf }
