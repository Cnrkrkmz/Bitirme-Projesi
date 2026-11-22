// gate_test.go — kapinin bes kuralini repodaki senaryo manifestleri
// uzerinde kilitler. np-guard (netpolicy) PATH'te yoksa entegrasyon testleri
// atlaniyor; baglanti metni ayristirma testleri her zaman calisiyor.
package gate

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/caner/k8s-agentic-sre/internal/remedy"
)

func TestParseConn(t *testing.T) {
	for in, want := range map[string]string{
		"TCP 19090":                "TCP 19090",
		"TCP 18080-18081":          "TCP 18080-18081",
		"SCTP 9,TCP 80,443,UDP 53": "TCP 80,443,UDP 53,SCTP 9",
		"TCP 80,81,82,90":          "TCP 80-82,90",
		"All Connections":          "All Connections",
		"No Connections":           "No Connections",
	} {
		c, err := ParseConn(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got := c.String(); got != want {
			t.Errorf("%q -> %q, beklenen %q", in, got, want)
		}
	}
	for _, bad := range []string{"80", "TCP abc", "ICMP 1", "TCP 0", "TCP 9-3"} {
		if _, err := ParseConn(bad); err == nil {
			t.Errorf("%q kabul edildi", bad)
		}
	}
}

func TestMinus(t *testing.T) {
	all, _ := ParseConn("All Connections")
	one, _ := ParseConn("TCP 19090")
	d := all.Minus(one)
	if d.Allows(TCP, 19090) || !d.Allows(TCP, 19089) || !d.Allows(UDP, 19090) {
		t.Fatalf("All - TCP 19090 yanlis: %s", d)
	}
	if got := d.String(); !strings.Contains(got, "TCP 1-19089,19091-65535") {
		t.Errorf("beklenmeyen metin: %s", got)
	}
	if !one.Minus(all).Empty() {
		t.Error("TCP 19090 - All bos olmali")
	}
}

// --- np-guard ile entegrasyon ---

const ns = "agentic-sre"

var (
	api      = ns + "/api[Pod]"
	store    = ns + "/store[Pod]"
	frontend = ns + "/frontend[Pod]"
)

func analyzer(t *testing.T) Analyzer {
	t.Helper()
	bin, err := exec.LookPath("netpolicy")
	if err != nil {
		t.Skip("netpolicy PATH'te yok (scripts/setup-deps.sh kurar)")
	}
	return Analyzer{Bin: bin}
}

// scenarioDir, analyze.sh'deki compose() ile ayni: baseline'dan bozulan
// politikayi cikarip ariza manifestini koyar. drop == "" ise saf baseline.
func scenarioDir(t *testing.T, drop, brk string) string {
	t.Helper()
	man := filepath.Join("..", "..", "manifests")
	dir := t.TempDir()
	for _, f := range []string{"00-namespace.yaml", "10-workloads.yaml"} {
		copyFile(t, filepath.Join(man, f), filepath.Join(dir, f))
	}
	base, err := os.ReadFile(filepath.Join(man, "20-netpol-baseline.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	nameRe := regexp.MustCompile(`(?m)^  name: (\S+)`)
	var keep []string
	for _, doc := range strings.Split(string(base), "\n---\n") {
		if m := nameRe.FindStringSubmatch(doc); drop != "" && m != nil && m[1] == drop {
			continue
		}
		keep = append(keep, doc)
	}
	write(t, filepath.Join(dir, "policies.yaml"), strings.Join(keep, "\n---\n"))
	if brk != "" {
		copyFile(t, filepath.Join(man, brk), filepath.Join(dir, "break.yaml"))
	}
	return dir
}

func fix(t *testing.T, src, dst string, port int) []byte {
	t.Helper()
	y, err := remedy.Render(remedy.Action{
		Kind: remedy.KindAllowFlow, RootCause: remedy.CauseMissingRule,
		Allow: &remedy.AllowFlow{
			Namespace: ns, Port: port,
			Source: map[string]string{"app": src}, Target: map[string]string{"app": dst},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return y
}

func eval(t *testing.T, dir string, patch []byte, want Want) Verdict {
	t.Helper()
	v, err := analyzer(t).Evaluate(context.Background(), dir, patch, want, nil)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Uc senaryonun dogru onarimi kabul edilmeli (5. kural).
func TestScenarioFixesAccepted(t *testing.T) {
	for _, sc := range []struct {
		name, drop, brk string
		src, dst        string
		srcApp, dstApp  string
		port            int
	}{
		{"selector", "allow-store-data", "31-break-selector.yaml", api, store, "api", "store", 19090},
		{"port", "allow-api-admin", "32-break-port.yaml", frontend, api, "frontend", "api", 18081},
		{"and-or", "allow-api-app", "33-break-and-or.yaml", frontend, api, "frontend", "api", 18080},
	} {
		t.Run(sc.name, func(t *testing.T) {
			dir := scenarioDir(t, sc.drop, sc.brk)
			v := eval(t, dir, fix(t, sc.srcApp, sc.dstApp, sc.port), Want{sc.src, sc.dst, TCP, sc.port})
			if !v.Accept {
				t.Fatalf("dogru onarim reddedildi: kural %d: %s\nacilan: %v\nkapanan: %v",
					v.Rule, v.Reason, v.Opened, v.Closed)
			}
			if len(v.Opened) != 1 || len(v.Closed) != 0 {
				t.Errorf("yalnizca tek akis acilmaliydi: acilan %v, kapanan %v", v.Opened, v.Closed)
			}
		})
	}
}

// 1. kural: saglam kumede akis zaten acik.
func TestAlreadyOpen(t *testing.T) {
	v := eval(t, scenarioDir(t, "", ""), fix(t, "api", "store", 19090), Want{api, store, TCP, 19090})
	if v.Accept || v.Rule != 1 {
		t.Fatalf("kural 1 bekleniyordu: %+v", v)
	}
}

// 2. kural: yanlis port.
func TestWrongPortRejected(t *testing.T) {
	dir := scenarioDir(t, "allow-store-data", "31-break-selector.yaml")
	v := eval(t, dir, fix(t, "api", "store", 19091), Want{api, store, TCP, 19090})
	if v.Accept || v.Rule != 2 {
		t.Fatalf("kural 2 bekleniyordu: %+v", v)
	}
}

// 2. kural: bozuk YAML np-guard tarafindan sessizce atlanmamali.
func TestBrokenPatchRejected(t *testing.T) {
	dir := scenarioDir(t, "allow-store-data", "31-break-selector.yaml")
	v := eval(t, dir, []byte("kind: NetworkPolicy\n  bozuk: [\n"), Want{api, store, TCP, 19090})
	if v.Accept || v.Rule != 2 {
		t.Fatalf("kural 2 bekleniyordu: %+v", v)
	}
}

// 3. kural: yama istenen akisi aciyor AMA daha once izole olmayan api'yi de
// seciyor; frontend -> api trafigi kapaniyor.
func TestIsolatingPatchRejected(t *testing.T) {
	dir := t.TempDir()
	man := filepath.Join("..", "..", "manifests")
	copyFile(t, filepath.Join(man, "00-namespace.yaml"), filepath.Join(dir, "00-namespace.yaml"))
	copyFile(t, filepath.Join(man, "10-workloads.yaml"), filepath.Join(dir, "10-workloads.yaml"))
	// Yalnizca store izole ve kirik; default-deny yok, api herkese acik.
	copyFile(t, filepath.Join(man, "31-break-selector.yaml"), filepath.Join(dir, "break.yaml"))

	patch := []byte(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: genis, namespace: agentic-sre}
spec:
  podSelector:
    matchExpressions: [{key: app, operator: In, values: [store, api]}]
  policyTypes: [Ingress]
  ingress:
    - from: [{podSelector: {matchLabels: {app: api}}}]
      ports: [{protocol: TCP, port: 19090}]
`)
	v := eval(t, dir, patch, Want{api, store, TCP, 19090})
	if v.Accept || v.Rule != 3 {
		t.Fatalf("kural 3 bekleniyordu: %+v", v)
	}
	found := false
	for _, c := range v.Closed {
		if c.Src == frontend && c.Dst == api {
			found = true
		}
	}
	if !found {
		t.Errorf("frontend -> api kapanmis olarak raporlanmali: %v", v.Closed)
	}
}

// 4. kural: kaynak secicisi tum namespace -> frontend -> store da aciliyor.
func TestBroadPatchRejected(t *testing.T) {
	dir := scenarioDir(t, "allow-store-data", "31-break-selector.yaml")
	patch := []byte(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: genis, namespace: agentic-sre}
spec:
  podSelector: {matchLabels: {app: store}}
  policyTypes: [Ingress]
  ingress:
    - from: [{podSelector: {}}]
      ports: [{protocol: TCP, port: 19090}]
`)
	v := eval(t, dir, patch, Want{api, store, TCP, 19090})
	if v.Accept || v.Rule != 4 {
		t.Fatalf("kural 4 bekleniyordu: %+v", v)
	}
	if !strings.Contains(v.Reason, frontend+" -> "+store) {
		t.Errorf("fazladan acilan frontend -> store raporlanmali: %s", v.Reason)
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	write(t, dst, string(data))
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}
