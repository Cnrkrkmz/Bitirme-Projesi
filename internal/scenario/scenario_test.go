// scenario_test.go — cevap anahtarinin (scenarios/expected.json) gercek
// manifestlerle uyustugunu np-guard ile sinar. Anahtar elle yazildigi icin
// burada yakalanmayan bir hata butun metrikleri sessizce bozar.
package scenario

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caner/k8s-agentic-sre/internal/gate"
)

const (
	expectedFile = "../../scenarios/expected.json"
	manifestDir  = "../../manifests"
)

func TestParseFlow(t *testing.T) {
	f, err := ParseFlow("frontend -> api:18081")
	if err != nil || f != (Flow{"frontend", "api", 18081}) {
		t.Fatalf("got %+v, %v", f, err)
	}
	if f.String() != "frontend -> api:18081" {
		t.Errorf("String: %q", f.String())
	}
	for _, bad := range []string{"frontend api:18081", "frontend -> api", "a -> b:0", "a -> b:70000", "A -> b:1"} {
		if _, err := ParseFlow(bad); err == nil {
			t.Errorf("%q kabul edildi", bad)
		}
	}
}

func TestLoad(t *testing.T) {
	e, err := Load(expectedFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d mesru akis, %d senaryo", len(e.Legit), len(e.Scenarios))
	if _, ok := e.Find("target"); !ok {
		t.Error("target senaryosu bulunamadi")
	}
}

func TestDropPolicy(t *testing.T) {
	y := "a\n  name: x\n---\nb\n  name: y\n---\nc\n  name: z"
	got, ok := dropPolicy(y, "y")
	if !ok || strings.Contains(got, "name: y") || !strings.Contains(got, "name: x") || !strings.Contains(got, "name: z") {
		t.Fatalf("dropPolicy: %q %v", got, ok)
	}
	if _, ok := dropPolicy(y, "yok"); ok {
		t.Error("olmayan politika bulundu")
	}
}

// TestLoadAdditive: 'policy' alani olmayan (politika EKLEYEN) senaryo
// kabul ediliyor; name ve file hala zorunlu.
func TestLoadAdditive(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "expected.json")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const head = `{"namespace":"ns","legit_flows":["api -> store:19090"],"scenarios":[`
	e, err := Load(write(t, head+`{"name":"egress","file":"36.yaml","broken":"api -> store:19090","cause":"missing_rule"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := e.Find("egress"); s.Policy != "" {
		t.Errorf("Policy %q, bos bekleniyordu", s.Policy)
	}
	if _, err := Load(write(t, head+`{"name":"egress","broken":"api -> store:19090","cause":"missing_rule"}]}`)); err == nil {
		t.Error("file alani olmayan senaryo kabul edildi")
	}
}

// fakeManifests, Compose'un okudugu dosyalarin en kucuk ornegini kurar.
func fakeManifests(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		"00-namespace.yaml":       "ns",
		"10-workloads.yaml":       "pods",
		"20-netpol-baseline.yaml": "a\n  name: x\n---\nb\n  name: y",
	} {
		files[name] = body
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestComposeAdditive: Policy bossa baseline aynen kalir, File eklenir; File
// baseline'daki bir adi tekrar tanimliyorsa hata verir (np-guard ayni adli
// iki politikayi kabul etmez).
func TestComposeAdditive(t *testing.T) {
	m := fakeManifests(t, map[string]string{
		"36-add.yaml":   "c\n  name: z",
		"37-clash.yaml": "c\n  name: y",
	})
	out := filepath.Join(t.TempDir(), "np")
	if err := Compose(m, out, &Scenario{Name: "add", File: "36-add.yaml"}); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{
		"policies.yaml": "a\n  name: x\n---\nb\n  name: y",
		"break.yaml":    "c\n  name: z",
	} {
		got, err := os.ReadFile(filepath.Join(out, file))
		if err != nil || string(got) != want {
			t.Errorf("%s: %q, beklenen %q (%v)", file, got, want, err)
		}
	}
	err := Compose(m, filepath.Join(t.TempDir(), "np"), &Scenario{Name: "clash", File: "37-clash.yaml"})
	if err == nil || !strings.Contains(err.Error(), `"y"`) {
		t.Errorf("ad cakismasi yakalanmadi: %v", err)
	}
}

// TestComposeAdditiveNPGuard: eklenen bir egress politikasi gercek
// manifestlerle birlestiriliyor ve np-guard yalnizca kestigi akisi kapali
// goruyor. api'nin cikisini yalnizca DNS'e daraltan politika api -> store'u
// keser; frontend -> api akislari etkilenmez.
func TestComposeAdditiveNPGuard(t *testing.T) {
	bin, err := exec.LookPath("netpolicy")
	if err != nil {
		t.Skip("netpolicy PATH'te yok")
	}
	e, err := Load(expectedFile)
	if err != nil {
		t.Fatal(err)
	}
	m := t.TempDir()
	for _, f := range []string{"00-namespace.yaml", "10-workloads.yaml", "20-netpol-baseline.yaml"} {
		if err := copyFile(filepath.Join(manifestDir, f), filepath.Join(m, f)); err != nil {
			t.Fatal(err)
		}
	}
	const egress = `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-egress-dns-only
  namespace: agentic-sre
spec:
  podSelector:
    matchLabels: { app: api }
  policyTypes: [Egress]
  egress:
    - ports:
        - { protocol: UDP, port: 53 }
        - { protocol: TCP, port: 53 }
`
	if err := os.WriteFile(filepath.Join(m, "36-egress.yaml"), []byte(egress), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "np")
	if err := Compose(m, out, &Scenario{Name: "egress", File: "36-egress.yaml"}); err != nil {
		t.Fatal(err)
	}
	table, _, err := gate.Analyzer{Bin: bin}.List(context.Background(), out)
	if err != nil {
		t.Fatal(err)
	}
	broken := Flow{"api", "store", 19090}
	for _, f := range e.Legit {
		p := gate.Pair{Src: e.Namespace + "/" + f.Src + "[Pod]", Dst: e.Namespace + "/" + f.Dst + "[Pod]"}
		if got, want := table[p].Allows("TCP", f.Port), f != broken; got != want {
			t.Errorf("%s: np-guard %s diyor, %s bekleniyordu", f, state(got), state(want))
		}
	}
}

// TestExpectedMatchesManifests: saglam kumede butun mesru akislar acik; her
// senaryoda YALNIZCA kendi broken akisi kapali, digerleri acik.
func TestExpectedMatchesManifests(t *testing.T) {
	bin, err := exec.LookPath("netpolicy")
	if err != nil {
		t.Skip("netpolicy PATH'te yok")
	}
	e, err := Load(expectedFile)
	if err != nil {
		t.Fatal(err)
	}
	an := gate.Analyzer{Bin: bin}

	// open: np-guard'in tablosuna gore akis acik mi.
	open := func(t *testing.T, sc *Scenario) map[Flow]bool {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "np")
		if err := Compose(manifestDir, dir, sc); err != nil {
			t.Fatal(err)
		}
		table, _, err := an.List(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		res := map[Flow]bool{}
		for _, f := range e.Legit {
			p := gate.Pair{Src: e.Namespace + "/" + f.Src + "[Pod]", Dst: e.Namespace + "/" + f.Dst + "[Pod]"}
			res[f] = table[p].Allows("TCP", f.Port)
		}
		return res
	}

	t.Run("baseline", func(t *testing.T) {
		for f, ok := range open(t, nil) {
			if !ok {
				t.Errorf("saglam kumede %s KAPALI; legit_flows yanlis ya da baseline bozuk", f)
			}
		}
	})
	for i := range e.Scenarios {
		sc := e.Scenarios[i]
		t.Run(sc.Name, func(t *testing.T) {
			got := open(t, &sc)
			for _, f := range e.Legit {
				want := f != sc.Broken // broken kapali, digerleri acik
				if got[f] != want {
					t.Errorf("%s: np-guard %s diyor, anahtar %s bekliyor", f, state(got[f]), state(want))
				}
			}
			t.Logf("kesilen: %s (beklenen teshis %s)", sc.Broken, sc.Cause)
		})
	}
}

func state(open bool) string {
	if open {
		return "ACIK"
	}
	return "KAPALI"
}
