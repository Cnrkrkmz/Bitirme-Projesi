package collect

// resolve.go — flowmon'un gordugu IP'leri pod kimliklerine cevirir.
//
// eBPF IP gorur, NetworkPolicy etiket konusur. Uretici "api -> store:19090"
// akisini acmak icin kaynak ve hedef pod'un ETIKETLERINE ihtiyac duyuyor;
// kapi ise np-guard'in is yuku adina ("agentic-sre/api[Pod]"). Ikisi de
// buradan geliyor.
//
// IP'ler gecici: pod yeniden baslayinca degisir, bitmis bir pod'un IP'si baska
// bir pod'a verilebilir. Bu yuzden cozumleme her zaman OLAYA YAKIN alinmis bir
// snapshot'a karsi yapilmali ve bitmis (Succeeded/Failed) pod'lar sayilmiyor.

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/caner/k8s-agentic-sre/internal/flow"
)

var (
	// ErrHostNetwork: IP bir dugume ait (hostNetwork pod'lar dugum IP'sini
	// paylasir). Hangi pod oldugu bilinemez, ve NetworkPolicy hostNetwork
	// pod'lara zaten uygulanmaz.
	ErrHostNetwork = errors.New("IP bir dugume ya da hostNetwork pod'a ait")
	// ErrNotInCluster: IP hicbir pod'a ya da Service'e ait degil.
	ErrNotInCluster = errors.New("IP kumede bir pod'a ya da Service'e ait degil")
)

// Endpoint, bir akisin bir ucu.
type Endpoint struct {
	Namespace string            `json:"namespace"`
	Pod       string            `json:"pod"`
	Labels    map[string]string `json:"labels"`
	// Workload, np-guard'in bu pod'u raporladigi ad. Kapi baglanti
	// tablosunda bu adi ariyor.
	Workload string `json:"workload"`
	// Via, IP bir Service'in ClusterIP'si ise o Service ("ns/ad").
	Via string `json:"via,omitempty"`
}

// WorkloadID, np-guard'in is yuku adi: sahibi olan pod sahibinin adiyla
// ("calico-system/calico-node[DaemonSet]"), sahipsiz pod kendi adiyla
// ("agentic-sre/api[Pod]") raporlanir. np-guard v1.4.4 ciktisiyla dogrulandi.
func (p Pod) WorkloadID() string {
	if p.OwnerName != "" {
		return fmt.Sprintf("%s/%s[%s]", p.Namespace, p.OwnerName, p.OwnerKind)
	}
	return fmt.Sprintf("%s/%s[Pod]", p.Namespace, p.Name)
}

func (p Pod) endpoint() Endpoint {
	return Endpoint{Namespace: p.Namespace, Pod: p.Name, Labels: p.Labels, Workload: p.WorkloadID()}
}

func (p Pod) live() bool { return p.Phase != "Succeeded" && p.Phase != "Failed" }

// Pod, ad ile pod bulur ("ns/ad").
func (s *Snapshot) Pod(nsName string) (Pod, bool) {
	ns, name, _ := strings.Cut(nsName, "/")
	for _, p := range s.Pods {
		if p.Namespace == ns && p.Name == name {
			return p, true
		}
	}
	return Pod{}, false
}

// Resolve, bir IP'yi pod'a cevirir. Once pod IP'leri, sonra Service
// ClusterIP'leri deneniyor.
//
// ClusterIP durumu: Calico eBPF modunda connect() aninda yuk dengeleme
// yapildigi icin flowmon genelde pod IP'sini gorur. Ama kube-proxy'li bir
// kumede ClusterIP gorulur; o zaman Service'in secicisine uyan pod'lar tek
// bir is yukune aitse o is yuku donuyor, degilse hangisine gidildigi
// bilinemez ve hata donuyor.
func (s *Snapshot) Resolve(ip netip.Addr) (Endpoint, error) {
	want := ip.String()
	var hits []Pod
	host := false
	for _, p := range s.Pods {
		if !p.live() || !contains(p.IPs, want) {
			continue
		}
		if p.HostNetwork {
			host = true
			continue
		}
		hits = append(hits, p)
	}
	switch {
	case len(hits) == 1:
		return hits[0].endpoint(), nil
	case len(hits) > 1:
		return Endpoint{}, fmt.Errorf("%s birden fazla pod'a ait: %s", want, podNames(hits))
	case host:
		return Endpoint{}, fmt.Errorf("%s: %w", want, ErrHostNetwork)
	}

	for _, svc := range s.Services {
		if !contains(svc.ClusterIPs, want) {
			continue
		}
		if len(svc.Selector) == 0 {
			return Endpoint{}, fmt.Errorf("%s: Service %s/%s secicisiz, arkasindaki pod bilinemez",
				want, svc.Namespace, svc.Name)
		}
		var backs []Pod
		workloads := map[string]bool{}
		for _, p := range s.Pods {
			if p.Namespace == svc.Namespace && p.live() && !p.HostNetwork && Matches(svc.Selector, p.Labels) {
				backs = append(backs, p)
				workloads[p.WorkloadID()] = true
			}
		}
		if len(backs) == 0 {
			return Endpoint{}, fmt.Errorf("%s: Service %s/%s arkasinda pod yok", want, svc.Namespace, svc.Name)
		}
		if len(workloads) > 1 {
			return Endpoint{}, fmt.Errorf("%s: Service %s/%s birden fazla is yukune gidiyor: %s",
				want, svc.Namespace, svc.Name, podNames(backs))
		}
		ep := backs[0].endpoint()
		ep.Via = svc.Namespace + "/" + svc.Name
		return ep, nil
	}
	return Endpoint{}, fmt.Errorf("%s: %w", want, ErrNotInCluster)
}

// Case, tek bir akis icin ureticinin ve kapinin girdisi ("vaka").
type Case struct {
	Flow flow.Flow `json:"flow"`
	Src  Endpoint  `json:"src"`
	Dst  Endpoint  `json:"dst"`
	// Unmodeled, snapshot'ta np-guard'in gormedigi politikalar. Bos degilse
	// kapinin hesabi kumenin tamamini yansitmiyor olabilir.
	Unmodeled []string `json:"unmodeled,omitempty"`
}

// BuildCase, gozlenen bir akisi iki ucu cozulmus bir vakaya cevirir.
func (s *Snapshot) BuildCase(f flow.Flow) (Case, error) {
	src, err := s.Resolve(f.Src)
	if err != nil {
		return Case{}, fmt.Errorf("kaynak: %w", err)
	}
	dst, err := s.Resolve(f.Dst)
	if err != nil {
		return Case{}, fmt.Errorf("hedef: %w", err)
	}
	return Case{Flow: f, Src: src, Dst: dst, Unmodeled: s.Meta.Unmodeled}, nil
}

// Matches, matchLabels semantigi: secicideki her anahtar etikette ayni
// degerle bulunmali. Bos secici her seye uyar.
func Matches(selector, labels map[string]string) bool {
	for k, v := range selector {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func podNames(ps []Pod) string {
	n := make([]string, len(ps))
	for i, p := range ps {
		n[i] = p.Namespace + "/" + p.Name
	}
	sort.Strings(n)
	return strings.Join(n, ", ")
}
