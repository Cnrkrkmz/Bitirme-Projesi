// Package scenario — ariza senaryolarinin cevap anahtari (scenarios/expected.json).
//
// # NE ISE YARIYOR
//
// Faz 3'te ajan her senaryoda kosulup sonucu olculecek. "Dogru mu yapti?"
// sorusunun cevabi bu dosyada:
//
//	legit_flows   saglam kumede acik olan ve her onarimdan sonra ACIK
//	              KALMASI gereken akislar -- PMR ve UPR'deki R kumesi
//	broken        senaryonun kestigi tek akis
//	cause         dogru teshis (ariza bizim tarafimizdan enjekte edildigi
//	              icin biliniyor; Proje Ozeti §8, "Diagnosis")
//
// Daha once bu bilgiler daginikti: teshis agent_test.go'da, kesilen akis
// scripts/env.sh'ta, mesru akislar scripts/analyze.sh'ta. Dosya elle
// yazildigi icin dogrulugu scenario_test.go'da np-guard ile sinaniyor.
package scenario

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/caner/k8s-agentic-sre/internal/remedy"
)

// Flow, tek bir pod -> pod akisi: "frontend -> api:18081". Kaynak ve hedef
// pod adlari; namespace Expected.Namespace. Protokol her zaman TCP (eBPF
// katmani yalnizca TCP izliyor).
type Flow struct {
	Src, Dst string
	Port     int
}

var reFlow = regexp.MustCompile(`^\s*([a-z0-9][-a-z0-9]*)\s*->\s*([a-z0-9][-a-z0-9]*):([0-9]+)\s*$`)

// ParseFlow, "kaynak -> hedef:port" bicimini cozer.
func ParseFlow(s string) (Flow, error) {
	m := reFlow.FindStringSubmatch(s)
	if m == nil {
		return Flow{}, fmt.Errorf("akis %q: beklenen bicim \"kaynak -> hedef:port\"", s)
	}
	port, _ := strconv.Atoi(m[3])
	if port < 1 || port > 65535 {
		return Flow{}, fmt.Errorf("akis %q: port 1-65535 araliginda degil", s)
	}
	return Flow{Src: m[1], Dst: m[2], Port: port}, nil
}

func (f Flow) String() string { return fmt.Sprintf("%s -> %s:%d", f.Src, f.Dst, f.Port) }

// UnmarshalJSON, akisi JSON'da duz metin olarak okur.
func (f *Flow) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := ParseFlow(s)
	if err != nil {
		return err
	}
	*f = v
	return nil
}

// Scenario, tek bir ariza ve yalnizca Broken akisini keser. Iki bicimi var:
//
//	Policy dolu   File, baseline'daki Policy adli politikanin uzerine yazar
//	              (selector, port, and-or ... senaryolari)
//	Policy bos    File baseline'a YENI bir politika ekler, hicbir sey
//	              cikarilmaz (ornegin kaynagin egress'ini daraltan politika)
type Scenario struct {
	Name   string           `json:"name"`
	File   string           `json:"file"`
	Policy string           `json:"policy,omitempty"`
	Broken Flow             `json:"broken"`
	Cause  remedy.RootCause `json:"cause"`
}

// Expected, cevap anahtarinin tamami.
type Expected struct {
	Namespace string     `json:"namespace"`
	Legit     []Flow     `json:"legit_flows"`
	Scenarios []Scenario `json:"scenarios"`
}

// Load, dosyayi okur ve ic tutarliligini denetler. Manifestlerle uyumu
// (np-guard) burada degil, testte sinaniyor.
func Load(path string) (*Expected, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var e Expected
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if e.Namespace == "" || len(e.Legit) == 0 || len(e.Scenarios) == 0 {
		return nil, fmt.Errorf("%s: namespace, legit_flows ve scenarios dolu olmali", path)
	}
	legit := map[Flow]bool{}
	for _, f := range e.Legit {
		if legit[f] {
			return nil, fmt.Errorf("%s: legit_flows'ta tekrar: %s", path, f)
		}
		legit[f] = true
	}
	names := map[string]bool{}
	for _, s := range e.Scenarios {
		switch {
		case s.Name == "" || s.File == "":
			return nil, fmt.Errorf("%s: senaryo %q: name ve file dolu olmali", path, s.Name)
		case names[s.Name]:
			return nil, fmt.Errorf("%s: senaryo adi tekrar ediyor: %s", path, s.Name)
		case !legit[s.Broken]:
			return nil, fmt.Errorf("%s: senaryo %s: kesilen akis %s legit_flows'ta yok", path, s.Name, s.Broken)
		case !s.Cause.Known():
			return nil, fmt.Errorf("%s: senaryo %s: bilinmeyen kok neden %q", path, s.Name, s.Cause)
		}
		names[s.Name] = true
	}
	return &e, nil
}

// Find, ada gore senaryo.
func (e *Expected) Find(name string) (Scenario, bool) {
	for _, s := range e.Scenarios {
		if s.Name == name {
			return s, true
		}
	}
	return Scenario{}, false
}

// Compose, np-guard'in okuyacagi dizini kurar: namespace, is yukleri ve
// politikalar. sc nil ise saglam kume. sc.Policy doluysa o politika
// baseline'dan cikarilir ve yerine sc.File konur (scripts/analyze.sh'taki
// compose ile ayni); bossa baseline oldugu gibi kalir ve sc.File eklenir.
// Statik analiz bir DIZIN okudugu icin ayni adli iki politika birakilamaz:
// eklenen dosya baseline'daki bir politikayla ayni adi tasiyorsa hata.
func Compose(manifests, dir string, sc *Scenario) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, f := range []string{"00-namespace.yaml", "10-workloads.yaml"} {
		if err := copyFile(filepath.Join(manifests, f), filepath.Join(dir, f)); err != nil {
			return err
		}
	}
	base, err := os.ReadFile(filepath.Join(manifests, "20-netpol-baseline.yaml"))
	if err != nil {
		return err
	}
	if sc == nil {
		return os.WriteFile(filepath.Join(dir, "policies.yaml"), base, 0o644)
	}
	if sc.Policy == "" {
		add, err := os.ReadFile(filepath.Join(manifests, sc.File))
		if err != nil {
			return err
		}
		for _, m := range reName.FindAllStringSubmatch(string(add), -1) {
			if _, clash := dropPolicy(string(base), m[1]); clash {
				return fmt.Errorf("senaryo %s: %s baseline'daki %q politikasini tekrar tanimliyor; uzerine yazmak icin 'policy' alanini doldurun", sc.Name, sc.File, m[1])
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "policies.yaml"), base, 0o644); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, "break.yaml"), add, 0o644)
	}
	kept, found := dropPolicy(string(base), sc.Policy)
	if !found {
		return fmt.Errorf("senaryo %s: baseline'da %q adli politika yok", sc.Name, sc.Policy)
	}
	if err := os.WriteFile(filepath.Join(dir, "policies.yaml"), []byte(kept), 0o644); err != nil {
		return err
	}
	return copyFile(filepath.Join(manifests, sc.File), filepath.Join(dir, "break.yaml"))
}

var reName = regexp.MustCompile(`(?m)^  name: (\S+)`)

// dropPolicy, cok belgeli YAML'dan adi name olan belgeyi cikarir.
func dropPolicy(yaml, name string) (string, bool) {
	docs := strings.Split(yaml, "\n---\n")
	kept := docs[:0]
	found := false
	for _, d := range docs {
		if m := reName.FindStringSubmatch(d); m != nil && m[1] == name {
			found = true
			continue
		}
		kept = append(kept, d)
	}
	return strings.Join(kept, "\n---\n"), found
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o644)
}
