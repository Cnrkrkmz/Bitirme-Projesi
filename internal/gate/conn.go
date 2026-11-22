package gate

// conn.go — np-guard'in baglanti metnini ("TCP 80,443,UDP 53") kume
// islemleri yapilabilir bir yapiya cevirir.
//
// Kapinin butun sorusu bir kume farki: "sonra" eksi "once" = yamanin actigi.
// np-guard bunu JSON olarak vermiyor (`diff` komutunun JSON ciktisi yok), ve
// `list -o json` baglantiyi serbest metin olarak yaziyor. Metni burada
// protokol basina port araliklarina ceviriyoruz.
//
// Gorulen bicimler (np-guard v1.4.4):
//
//	All Connections
//	No Connections
//	TCP 19090
//	TCP 18080-18081
//	SCTP 9,TCP 80,443,UDP 53

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Protokoller. "All Connections" TCP/UDP/SCTP disindaki protokolleri de
// (ICMP vb.) kapsiyor; onlari portsuz tek bir sozde protokolle temsil
// ediyoruz ki "TCP 19090" -> "All Connections" degisimi de fark olarak gorunsun.
const (
	TCP   = "TCP"
	UDP   = "UDP"
	SCTP  = "SCTP"
	other = "OTHER"
)

var allProtos = []string{TCP, UDP, SCTP, other}

type portRange struct{ lo, hi int }

// Conn, iki is yuku arasindaki izinli baglantilar: protokol -> sirali,
// ortusmeyen port araliklari. Bos Conn = hicbir baglanti.
type Conn map[string][]portRange

// AllConns, "All Connections" karsiligi.
func AllConns() Conn {
	c := Conn{}
	for _, p := range []string{TCP, UDP, SCTP} {
		c[p] = []portRange{{1, 65535}}
	}
	c[other] = []portRange{{0, 0}}
	return c
}

// ParseConn, np-guard'in baglanti metnini cozer.
func ParseConn(s string) (Conn, error) {
	s = strings.TrimSpace(s)
	switch s {
	case "All Connections":
		return AllConns(), nil
	case "No Connections", "":
		return Conn{}, nil
	}
	c := Conn{}
	proto := ""
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if p, rest, ok := strings.Cut(tok, " "); ok {
			proto, tok = p, strings.TrimSpace(rest)
			switch proto {
			case TCP, UDP, SCTP:
			default:
				return nil, fmt.Errorf("bilinmeyen protokol %q: %q", proto, s)
			}
		}
		if proto == "" {
			return nil, fmt.Errorf("protokolsuz port: %q", s)
		}
		r, err := parseRange(tok)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", s, err)
		}
		c[proto] = append(c[proto], r)
	}
	c.normalize()
	return c, nil
}

func parseRange(s string) (portRange, error) {
	lo, hi, isRange := strings.Cut(s, "-")
	a, err := strconv.Atoi(lo)
	if err != nil {
		return portRange{}, fmt.Errorf("gecersiz port %q", s)
	}
	b := a
	if isRange {
		if b, err = strconv.Atoi(hi); err != nil {
			return portRange{}, fmt.Errorf("gecersiz port araligi %q", s)
		}
	}
	if a < 1 || b > 65535 || a > b {
		return portRange{}, fmt.Errorf("gecersiz port araligi %q", s)
	}
	return portRange{a, b}, nil
}

// normalize, araliklari siralar ve bitisik/ortusenleri birlestirir.
func (c Conn) normalize() {
	for p, rs := range c {
		if len(rs) == 0 {
			delete(c, p)
			continue
		}
		sort.Slice(rs, func(i, j int) bool { return rs[i].lo < rs[j].lo })
		out := rs[:1]
		for _, r := range rs[1:] {
			last := &out[len(out)-1]
			if r.lo <= last.hi+1 {
				if r.hi > last.hi {
					last.hi = r.hi
				}
				continue
			}
			out = append(out, r)
		}
		c[p] = out
	}
}

// Empty, hicbir baglanti yoksa true.
func (c Conn) Empty() bool { return len(c) == 0 }

// Allows, tek bir protokol/portun izinli olup olmadigi.
func (c Conn) Allows(proto string, port int) bool {
	for _, r := range c[proto] {
		if r.lo <= port && port <= r.hi {
			return true
		}
	}
	return false
}

// Minus, c'de olup d'de olmayan baglantilar.
func (c Conn) Minus(d Conn) Conn {
	out := Conn{}
	for p, rs := range c {
		cur := append([]portRange(nil), rs...)
		for _, cut := range d[p] {
			var next []portRange
			for _, r := range cur {
				if cut.hi < r.lo || cut.lo > r.hi {
					next = append(next, r)
					continue
				}
				if r.lo < cut.lo {
					next = append(next, portRange{r.lo, cut.lo - 1})
				}
				if r.hi > cut.hi {
					next = append(next, portRange{cut.hi + 1, r.hi})
				}
			}
			cur = next
		}
		if len(cur) > 0 {
			out[p] = cur
		}
	}
	return out
}

// String, np-guard'in bicimine yakin okunur metin.
func (c Conn) String() string {
	if c.Empty() {
		return "No Connections"
	}
	if c.Minus(AllConns()).Empty() && AllConns().Minus(c).Empty() {
		return "All Connections"
	}
	var parts []string
	for _, p := range allProtos {
		rs, ok := c[p]
		if !ok {
			continue
		}
		if p == other {
			parts = append(parts, "diger protokoller")
			continue
		}
		ports := make([]string, len(rs))
		for i, r := range rs {
			if r.lo == r.hi {
				ports[i] = strconv.Itoa(r.lo)
			} else {
				ports[i] = fmt.Sprintf("%d-%d", r.lo, r.hi)
			}
		}
		parts = append(parts, p+" "+strings.Join(ports, ","))
	}
	return strings.Join(parts, ",")
}
