// scenario_test.go — cevap anahtarinin (scenarios/expected.json) gercek
// manifestlerle uyustugunu np-guard ile sinar. Anahtar elle yazildigi icin
// burada yakalanmayan bir hata butun metrikleri sessizce bozar.
package scenario

import (
	"context"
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
