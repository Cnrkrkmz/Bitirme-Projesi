// Package generate — bir vakadan (collect.Case) onarim eylemi (remedy.Action)
// uretir.
//
// # NE ISE YARIYOR
//
// Kapali dongunun "Teshis" ve "Uret" adimlari (Proje Ozeti §3, 2-3). Bu
// paketteki RuleBased Faz 2'nin ureticisi ve degerlendirmedeki Kol A'nin
// (§8, kural tabanli taban cizgisi) kendisi. Faz 4'te LLM ayni Generator
// arayuzunu uygulayacak; geri kalan boru hatti (sablon, kapi, uygulayici)
// degismeyecek. Iki uretici ayni vakalarla beslenip ciktilari ayni kapidan
// gecirildigi icin karsilastirma adil.
//
// # KURALLAR
//
//	refused             -> no_action / not_policy   (yol acik, portta dinleyen yok)
//	dropped, hedef izole degil
//	                    -> no_action / not_policy   (dusurmeyi NetworkPolicy yapmiyor)
//	dropped, bir kural akisi zaten aciyor
//	                    -> no_action / not_policy   (np-guard ile ayni sonuc: kapi kural 1)
//	dropped, aksi halde -> allow_flow, kok neden su siraya gore:
//	    and_or_confusion   portu tutan bir kuralda podSelector kaynaga uyuyor
//	                       ama AYNI ogedeki namespaceSelector uymuyor
//	    wrong_target       hedefi SECMEYEN bir politikada kaynagi ve portu
//	                       tutan kural var (kural yanlis pod'a uygulanmis)
//	    protocol_mismatch  kaynagi secen bir kural port numarasini tutuyor
//	                       ama TCP degil (UDP/SCTP)
//	    selector_mismatch  portu tutan bir kural var ama kaynagi secmiyor
//	    port_mismatch      kaynagi secen bir kural var ama portu tutmuyor
//	    missing_rule       hicbiri
//
// Sira, portu tutan kuralin daha guclu bir kanit olmasindan: and-or
// senaryosunda frontend'i secen ama 18081'i acan baska bir kural da var;
// "port hatasi" demek yanlis olurdu.
//
// # BILEREK BILMEDIGI SEYLER
//
// matchExpressions, adlandirilmis portlar, etiket yazim hatasi gibi "niyet"
// sorulari. Bunlarla karsilasinca teshisini "bilinmiyor" kanitiyla birlikte
// veriyor. LLM'in Kol A'yi gecmesi beklenen yerler tam olarak bunlar.
package generate

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/caner/k8s-agentic-sre/internal/collect"
	"github.com/caner/k8s-agentic-sre/internal/remedy"
)

// Proposal, ureticinin ciktisi: eylem ve onu destekleyen kanitlar.
type Proposal struct {
	Action   remedy.Action `json:"action"`
	Evidence []string      `json:"evidence"`
}

// Generator, Faz 2'de kural tabanli, Faz 4'te LLM.
type Generator interface {
	Propose(ctx context.Context, s *collect.Snapshot, c collect.Case) (Proposal, error)
}

// RuleBased, deterministik uretici (Kol A).
type RuleBased struct{}

// Propose, vakayi kurallara gore teshis eder ve eylemi doldurur.
func (RuleBased) Propose(_ context.Context, s *collect.Snapshot, c collect.Case) (Proposal, error) {
	var ev []string
	note := func(format string, a ...any) { ev = append(ev, fmt.Sprintf(format, a...)) }
	noAction := func(reason string) Proposal {
		return Proposal{Action: remedy.Action{Kind: remedy.KindNoAction,
			RootCause: remedy.CauseNotPolicy, Reason: reason}, Evidence: ev}
	}

	f := c.Flow
	port := int(f.Dport)
	note("eBPF: %s -> %s:%d  established=%d dropped=%d refused=%d",
		c.Src.Workload, c.Dst.Workload, port, f.Established, f.Dropped, f.Refused)

	if f.Dropped == 0 {
		if f.Refused > 0 {
			return noAction("baglanti RST ile reddedildi: yol acik, hedef portta dinleyen yok"), nil
		}
		return Proposal{}, fmt.Errorf("akista basarisiz deneme yok")
	}

	// 1) Hedefi secen, Ingress'i kisitlayan politikalar.
	var selecting []collect.NetworkPolicy
	for _, np := range s.Policies {
		if np.Namespace != c.Dst.Namespace || !np.AffectsIngress {
			continue
		}
		m, known := np.PodSelector.Match(c.Dst.Labels)
		if !known {
			note("%s: podSelector matchExpressions iceriyor, hedefi sectigi varsayildi", np.Name)
		}
		if m {
			selecting = append(selecting, np)
		}
	}
	if len(selecting) == 0 {
		msg := "hedefi secen hicbir NetworkPolicy yok (hedef izole degil): dusurmeyi NetworkPolicy yapmiyor"
		if len(c.Unmodeled) > 0 {
			msg += "; np-guard'in gormedigi kurallar var: " + strings.Join(c.Unmodeled, ", ")
		}
		return noAction(msg), nil
	}
	names := make([]string, len(selecting))
	for i, np := range selecting {
		names[i] = np.Name
	}
	note("hedefi secen politikalar: %s", strings.Join(names, ", "))

	// 2) Her ingress kuralini kaynak ve port acisindan degerlendir.
	var andOr, selector, portMis, protoMis []string
	for _, np := range selecting {
		for i, r := range np.Ingress {
			id := fmt.Sprintf("%s ingress[%d]", np.Name, i)
			peerOK, peerKnown, andOrHit := matchPeers(s, np.Namespace, r.From, c.Src)
			portOK, portKnown := matchPorts(r.Ports, port)
			if !peerKnown || !portKnown {
				note("%s: secici ya da port degerlendirilemedi (matchExpressions / adlandirilmis port)", id)
			}
			switch {
			case peerOK && portOK:
				note("%s akisi aciyor", id)
				return noAction(id + " bu akisa zaten izin veriyor: dusurme NetworkPolicy'den degil"), nil
			case portOK && andOrHit:
				andOr = append(andOr, id)
			case portOK:
				selector = append(selector, id)
			case peerOK:
				if p := otherProtocol(r.Ports, port); p != "" {
					protoMis = append(protoMis, fmt.Sprintf("%s (%s)", id, p))
				} else {
					portMis = append(portMis, id)
				}
			}
		}
	}

	// 3) Hedefi SECMEYEN politikalar: kaynagi ve portu tutan bir kural
	// varsa, kural dogru yazilmis ama yanlis pod'a uygulanmis olabilir.
	var wrongTarget []string
	for _, np := range s.Policies {
		if np.Namespace != c.Dst.Namespace || !np.AffectsIngress {
			continue
		}
		if m, _ := np.PodSelector.Match(c.Dst.Labels); m {
			continue
		}
		for i, r := range np.Ingress {
			peerOK, _, _ := matchPeers(s, np.Namespace, r.From, c.Src)
			portOK, _ := matchPorts(r.Ports, port)
			if peerOK && portOK {
				wrongTarget = append(wrongTarget, fmt.Sprintf("%s ingress[%d] (podSelector %v)",
					np.Name, i, np.PodSelector.MatchLabels))
			}
		}
	}

	// Sira kanitin gucune gore: kaynagi VE portu tutan bir kural (yanlis
	// hedef, yanlis protokol) yalnizca birini tutan kuraldan daha guclu.
	cause := remedy.CauseMissingRule
	switch {
	case len(andOr) > 0:
		cause = remedy.CauseAndOrConfusion
		note("port tutuyor, podSelector kaynaga uyuyor ama ayni ogedeki namespaceSelector uymuyor (VE): %s",
			strings.Join(andOr, ", "))
	case len(wrongTarget) > 0:
		cause = remedy.CauseWrongTarget
		note("kaynagi ve portu tutan kural var ama hedefi secmiyor (yanlis pod'a uygulanmis): %s",
			strings.Join(wrongTarget, ", "))
	case len(protoMis) > 0:
		cause = remedy.CauseProtocolMismatch
		note("kaynak seciliyor, port %d var ama protokol TCP degil: %s", port, strings.Join(protoMis, ", "))
	case len(selector) > 0:
		cause = remedy.CauseSelectorMismatch
		note("port tutuyor ama kaynak secilmiyor: %s", strings.Join(selector, ", "))
	case len(portMis) > 0:
		cause = remedy.CausePortMismatch
		note("kaynak seciliyor ama port %d yok: %s", port, strings.Join(portMis, ", "))
	default:
		note("bu akisa yakin hicbir kural yok")
	}

	// 4) Eylem: yeni, dar bir politika. Etiketler kumenin mevcut
	// politikalarinin kullandigi anahtarlardan seciliyor.
	keys := conventionKeys(s.Policies)
	src, dst := pickLabels(c.Src.Labels, keys), pickLabels(c.Dst.Labels, keys)
	if len(src) == 0 || len(dst) == 0 {
		return Proposal{Action: remedy.Action{Kind: remedy.KindNoAction, RootCause: cause,
			Reason: "kaynak ya da hedef pod'un etiketi yok: dar bir kural yazilamaz"}, Evidence: ev}, nil
	}
	note("secilen etiketler: kaynak %v, hedef %v (politikalarda kullanilan anahtarlar: %s)",
		src, dst, strings.Join(sortedKeys(keys), ","))

	af := &remedy.AllowFlow{Namespace: c.Dst.Namespace, Target: dst, Source: src, Port: port}
	if c.Src.Namespace != c.Dst.Namespace {
		af.SourceNamespace = c.Src.Namespace
	}
	a := remedy.Action{Kind: remedy.KindAllowFlow, RootCause: cause, Allow: af}
	if err := a.Validate(); err != nil {
		return Proposal{}, err
	}
	return Proposal{Action: a, Evidence: ev}, nil
}

// matchPeers, from listesinin kaynagi secip secmedigi. andOr: bir ogede
// podSelector kaynaga uyuyor ama ayni ogedeki namespaceSelector uymuyor.
func matchPeers(s *collect.Snapshot, policyNS string, from []collect.Peer, src collect.Endpoint) (ok, known, andOr bool) {
	known = true
	if len(from) == 0 {
		return true, true, false // from yok = her kaynak
	}
	srcNSLabels := s.NamespaceLabels(src.Namespace)
	for _, p := range from {
		if p.IPBlock {
			continue // pod -> pod trafiginde ipBlock eslesmesi uygulamaya bagli
		}
		podOK, podKnown := true, true
		if p.PodSelector != nil {
			podOK, podKnown = p.PodSelector.Match(src.Labels)
		}
		var nsOK, nsKnown bool
		if p.NamespaceSelector != nil {
			nsOK, nsKnown = p.NamespaceSelector.Match(srcNSLabels)
		} else {
			nsOK, nsKnown = src.Namespace == policyNS, true
		}
		known = known && podKnown && nsKnown
		if podOK && nsOK {
			return true, known, false
		}
		if podOK && p.PodSelector != nil && p.NamespaceSelector != nil && !nsOK {
			andOr = true
		}
	}
	return false, known, andOr
}

func matchPorts(ports []collect.PolicyPort, port int) (ok, known bool) {
	if len(ports) == 0 {
		return true, true
	}
	known = true
	for _, p := range ports {
		m, k := p.Matches("TCP", port)
		known = known && k
		if m {
			return true, known
		}
	}
	return false, known
}

// otherProtocol, port numarasini TCP disinda bir protokolle tutan ilk
// kuralin protokolu (yoksa ""). Akislarimiz TCP: eBPF yalnizca TCP izliyor.
func otherProtocol(ports []collect.PolicyPort, port int) string {
	for _, p := range ports {
		for _, proto := range []string{"UDP", "SCTP"} {
			if m, _ := p.Matches(proto, port); m && p.Port != 0 {
				return proto
			}
		}
	}
	return ""
}

// conventionKeys, kumedeki politikalarin matchLabels'larinda kullanilan
// etiket anahtarlari. Yeni politika kumenin kendi diliyle yazilsin diye:
// politikalar "app" ile yaziliyorsa pod'un "tier" etiketi kullanilmaz.
func conventionKeys(ps []collect.NetworkPolicy) map[string]bool {
	keys := map[string]bool{}
	add := func(sel *collect.Selector) {
		if sel == nil {
			return
		}
		for k := range sel.MatchLabels {
			keys[k] = true
		}
	}
	for _, np := range ps {
		add(&np.PodSelector)
		for _, r := range np.Ingress {
			for _, p := range r.From {
				add(p.PodSelector)
			}
		}
	}
	return keys
}

// Pod'a ozgu, her replikada farkli ya da her yeniden olusturmada degisen
// etiketler: bunlarla yazilan kural ya fazla dar ya da kalici degil.
var volatile = map[string]bool{
	"pod-template-hash":                  true,
	"controller-revision-hash":           true,
	"pod-template-generation":            true,
	"statefulset.kubernetes.io/pod-name": true,
	"apps.kubernetes.io/pod-index":       true,
}

// pickLabels: once kumenin kullandigi anahtarlar, yoksa yaygin uygulama
// adi anahtarlari, o da yoksa kalici butun etiketler.
func pickLabels(labels map[string]string, convention map[string]bool) map[string]string {
	out := map[string]string{}
	for k, v := range labels {
		if convention[k] && !volatile[k] {
			out[k] = v
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, k := range []string{"app.kubernetes.io/name", "app", "k8s-app"} {
		if v, ok := labels[k]; ok {
			return map[string]string{k: v}
		}
	}
	for k, v := range labels {
		if !volatile[k] {
			out[k] = v
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
