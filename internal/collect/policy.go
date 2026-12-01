package collect

// policy.go — networking.k8s.io/v1 NetworkPolicy'lerin ureticinin teshis icin
// okudugu kismi.
//
// Kapi politikalari np-guard'a birakiyor; burasi np-guard'in YERINE gecmiyor.
// Kural tabanli uretici "hangi kural bu akisi neden acmiyor?" sorusunu sormak
// icin politikalarin yapisina bakmak zorunda (kok neden siniflandirmasi), ve
// np-guard bu yapisal bilgiyi vermiyor. Semantik burada bilerek kisitli:
// matchExpressions ve adlandirilmis portlar degerlendirilmiyor, "bilinmiyor"
// olarak isaretleniyor. Yanlis bir sonuc yerine "bilmiyorum" donmek, kapi
// zaten nihai karari verdigi icin guvenli.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// NetworkPolicy, bir politikanin teshis icin gereken alanlari.
type NetworkPolicy struct {
	Namespace string
	Name      string
	// ResourceVersion, nesne her degistiginde API sunucusunun artirdigi
	// surum; PolicyFingerprint bununla "politikalar degisti mi" sorusunu sorar.
	ResourceVersion string
	PodSelector     Selector
	Ingress         []IngressRule
	// AffectsIngress, politika Ingress'i kisitliyorsa true (policyTypes'ta
	// Ingress var ya da policyTypes bos -- Kubernetes varsayilani).
	AffectsIngress bool
}

// Selector, LabelSelector. Expressions doluysa yalnizca matchLabels'a
// bakarak karar verilemez.
type Selector struct {
	MatchLabels map[string]string
	Expressions bool
}

// Match, secicinin etiketlere uyup uymadigi; known=false ise
// matchExpressions yuzunden karar verilemedi.
func (s Selector) Match(labels map[string]string) (match, known bool) {
	if !Matches(s.MatchLabels, labels) {
		return false, true // matchLabels zaten uymuyor: ifadeler fark etmez
	}
	return true, !s.Expressions
}

// IngressRule, bir ingress ogesi. From bos = her kaynak; Ports bos = her port.
type IngressRule struct {
	From  []Peer
	Ports []PolicyPort
}

// Peer, from listesinin bir ogesi. Ayni ogede podSelector ve
// namespaceSelector birlikteyse VE anlamina gelir.
type Peer struct {
	PodSelector       *Selector
	NamespaceSelector *Selector
	IPBlock           bool
}

// PolicyPort, tek bir port ya da [Port, EndPort] araligi. Named doluysa
// port adla verilmis (container port adi) ve burada cozulmuyor.
type PolicyPort struct {
	Protocol string
	Port     int // 0 = butun portlar
	EndPort  int
	Named    string
}

// Matches, (proto, port) bu kurala uyuyor mu; known=false adlandirilmis port.
func (p PolicyPort) Matches(proto string, port int) (match, known bool) {
	if p.Protocol != proto {
		return false, true
	}
	if p.Named != "" {
		return false, false
	}
	if p.Port == 0 {
		return true, true
	}
	hi := p.Port
	if p.EndPort > 0 {
		hi = p.EndPort
	}
	return p.Port <= port && port <= hi, true
}

func parsePolicies(data []byte) ([]NetworkPolicy, error) {
	type rawSel struct {
		MatchLabels      map[string]string `json:"matchLabels"`
		MatchExpressions []json.RawMessage `json:"matchExpressions"`
	}
	var l kList[struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			PodSelector rawSel   `json:"podSelector"`
			PolicyTypes []string `json:"policyTypes"`
			Ingress     []struct {
				From []struct {
					PodSelector       *rawSel          `json:"podSelector"`
					NamespaceSelector *rawSel          `json:"namespaceSelector"`
					IPBlock           *json.RawMessage `json:"ipBlock"`
				} `json:"from"`
				Ports []struct {
					Protocol string          `json:"protocol"`
					Port     json.RawMessage `json:"port"`
					EndPort  int             `json:"endPort"`
				} `json:"ports"`
			} `json:"ingress"`
		} `json:"spec"`
	}]
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, err
	}
	sel := func(r *rawSel) *Selector {
		if r == nil {
			return nil
		}
		return &Selector{MatchLabels: r.MatchLabels, Expressions: len(r.MatchExpressions) > 0}
	}
	var out []NetworkPolicy
	for _, it := range l.Items {
		np := NetworkPolicy{
			Namespace:       it.Metadata.Namespace,
			Name:            it.Metadata.Name,
			ResourceVersion: it.Metadata.ResourceVersion,
			PodSelector:     *sel(&it.Spec.PodSelector),
		}
		np.AffectsIngress = len(it.Spec.PolicyTypes) == 0
		for _, t := range it.Spec.PolicyTypes {
			if t == "Ingress" {
				np.AffectsIngress = true
			}
		}
		for _, in := range it.Spec.Ingress {
			var r IngressRule
			for _, f := range in.From {
				r.From = append(r.From, Peer{
					PodSelector:       sel(f.PodSelector),
					NamespaceSelector: sel(f.NamespaceSelector),
					IPBlock:           f.IPBlock != nil,
				})
			}
			for _, p := range in.Ports {
				pp := PolicyPort{Protocol: p.Protocol, EndPort: p.EndPort}
				if pp.Protocol == "" {
					pp.Protocol = "TCP"
				}
				if len(p.Port) > 0 {
					var s string
					if err := json.Unmarshal(p.Port, &s); err == nil {
						if n, err := strconv.Atoi(s); err == nil {
							pp.Port = n
						} else {
							pp.Named = s
						}
					} else if err := json.Unmarshal(p.Port, &pp.Port); err != nil {
						return nil, fmt.Errorf("%s/%s: gecersiz port %s", np.Namespace, np.Name, p.Port)
					}
				}
				r.Ports = append(r.Ports, pp)
			}
			np.Ingress = append(np.Ingress, r)
		}
		out = append(out, np)
	}
	return out, nil
}

// NamespaceLabels, bir namespace'in etiketleri (yoksa nil).
func (s *Snapshot) NamespaceLabels(ns string) map[string]string {
	for _, n := range s.Namespaces {
		if n.Name == ns {
			return n.Labels
		}
	}
	return nil
}

// PolicyFingerprint, snapshot'taki politika kumesinin ozeti: her politikanin
// adi ve surumu, arti np-guard'in gormedigi politikalarin adlari.
//
// Uygulamadan hemen once kume yeniden okunur ve bu ozet karsilastirilir
// (Proje Ozeti §3.5, "precondition recheck"): kapi kararini bir snapshot'a
// gore verdi; arada biri bir politikayi degistirdiyse o karar artik gecerli
// degil. Calico/ANP kurallarinin yalnizca adlari izleniyor, iceriklerindeki
// degisiklik bu ozete yansimaz.
func (s *Snapshot) PolicyFingerprint() string {
	parts := make([]string, 0, len(s.Policies)+len(s.Meta.Unmodeled))
	for _, p := range s.Policies {
		parts = append(parts, p.Namespace+"/"+p.Name+"@"+p.ResourceVersion)
	}
	parts = append(parts, s.Meta.Unmodeled...)
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:8])
}
