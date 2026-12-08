// agent_test.go — boru hattini (uretici + sablon + kapi) repodaki uc ariza
// senaryosunun kopyasi uzerinde uctan uca sinar. Snapshot sahte bir
// kubectl ile kuruluyor; kapi gercek np-guard'i calistiriyor (PATH'te
// yoksa test atlaniyor).
package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/caner/k8s-agentic-sre/internal/collect"
	"github.com/caner/k8s-agentic-sre/internal/flow"
	"github.com/caner/k8s-agentic-sre/internal/gate"
	"github.com/caner/k8s-agentic-sre/internal/generate"
	"github.com/caner/k8s-agentic-sre/internal/remedy"
)

const (
	ipFrontend = "10.0.0.1"
	ipAPI      = "10.0.0.2"
	ipStore    = "10.0.0.3"
)

const pods = `{"apiVersion":"v1","kind":"List","items":[
 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"frontend","namespace":"agentic-sre","labels":{"app":"frontend","tier":"web"}},
  "spec":{"containers":[{"name":"c","image":"busybox"}]},"status":{"phase":"Running","podIP":"10.0.0.1","podIPs":[{"ip":"10.0.0.1"}]}},
 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"api","namespace":"agentic-sre","labels":{"app":"api","tier":"backend"}},
  "spec":{"containers":[{"name":"c","image":"busybox","ports":[{"containerPort":18080},{"containerPort":18081}]}]},
  "status":{"phase":"Running","podIP":"10.0.0.2","podIPs":[{"ip":"10.0.0.2"}]}},
 {"apiVersion":"v1","kind":"Pod","metadata":{"name":"store","namespace":"agentic-sre","labels":{"app":"store","tier":"data"}},
  "spec":{"containers":[{"name":"c","image":"busybox","ports":[{"containerPort":19090}]}]},
  "status":{"phase":"Running","podIP":"10.0.0.3","podIPs":[{"ip":"10.0.0.3"}]}}
]}`

// manifests/20-netpol-baseline.yaml'in JSON karsiligi; senaryolar asagida
// tek bir politikayi degistiriyor (manifests/3x-break-*.yaml ile ayni).
var baseline = map[string]string{
	"default-deny-ingress": `{"podSelector":{},"policyTypes":["Ingress"]}`,
	"allow-api-app":        allow("api", `{"podSelector":{"matchLabels":{"app":"frontend"}}}`, 18080),
	"allow-api-admin":      allow("api", `{"podSelector":{"matchLabels":{"app":"frontend"}}}`, 18081),
	"allow-store-data":     allow("store", `{"podSelector":{"matchLabels":{"app":"api"}}}`, 19090),
}

func allow(target, peer string, port int) string {
	return allowProto(target, peer, "TCP", port)
}

func allowProto(target, peer, proto string, port int) string {
	return `{"podSelector":{"matchLabels":{"app":"` + target + `"}},"policyTypes":["Ingress"],` +
		`"ingress":[{"from":[` + peer + `],"ports":[{"protocol":"` + proto + `","port":` + strconv.Itoa(port) + `}]}]}`
}

func policies(override map[string]string, drop ...string) string {
	var items []string
	for _, name := range []string{"default-deny-ingress", "allow-api-app", "allow-api-admin", "allow-store-data"} {
		spec, skip := baseline[name], false
		for _, d := range drop {
			skip = skip || d == name
		}
		if skip {
			continue
		}
		if o, ok := override[name]; ok {
			spec = o
		}
		items = append(items, `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy",`+
			`"metadata":{"name":"`+name+`","namespace":"agentic-sre"},"spec":`+spec+`}`)
	}
	return `{"apiVersion":"v1","kind":"List","items":[` + strings.Join(items, ",") + `]}`
}

func snapshot(t *testing.T, pols string) (*collect.Snapshot, string) {
	t.Helper()
	run := func(_ context.Context, args ...string) ([]byte, error) {
		switch args[1] {
		case "namespaces":
			return []byte(`{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"Namespace",` +
				`"metadata":{"name":"agentic-sre","labels":{"kubernetes.io/metadata.name":"agentic-sre"}}}]}`), nil
		case "pods":
			return []byte(pods), nil
		case "services":
			return []byte(`{"apiVersion":"v1","kind":"List","items":[]}`), nil
		case "networkpolicies.networking.k8s.io":
			return []byte(pols), nil
		}
		return nil, errNoType
	}
	s, err := collect.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := s.WriteDir(dir); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

type noTypeErr struct{}

func (noTypeErr) Error() string { return `the server doesn't have a resource type "x"` }

var errNoType = noTypeErr{}

func pipeline(t *testing.T) Pipeline {
	t.Helper()
	bin, err := exec.LookPath("netpolicy")
	if err != nil {
		t.Skip("netpolicy PATH'te yok")
	}
	return Pipeline{Gen: generate.RuleBased{}, Gate: gate.Analyzer{Bin: bin}}
}

func run(t *testing.T, pols, src, dst string, port uint16, dropped, refused uint64) Result {
	t.Helper()
	p := pipeline(t)
	s, dir := snapshot(t, pols)
	c, err := s.BuildCase(flow.Flow{Key: flow.Key{
		Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Dport: port,
	}, Dropped: dropped, Refused: refused})
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Process(context.Background(), s, dir, c)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestScenarios(t *testing.T) {
	for _, sc := range []struct {
		name     string
		override map[string]string
		src, dst string
		port     uint16
		cause    remedy.RootCause
	}{
		{"selector", map[string]string{
			"allow-store-data": allow("store", `{"podSelector":{"matchLabels":{"app":"api-v2"}}}`, 19090),
		}, ipAPI, ipStore, 19090, remedy.CauseSelectorMismatch},
		{"port", map[string]string{
			"allow-api-admin": allow("api", `{"podSelector":{"matchLabels":{"app":"frontend"}}}`, 18082),
		}, ipFrontend, ipAPI, 18081, remedy.CausePortMismatch},
		{"and-or", map[string]string{
			"allow-api-app": allow("api", `{"namespaceSelector":{"matchLabels":{"name":"monitoring"}},`+
				`"podSelector":{"matchLabels":{"app":"frontend"}}}`, 18080),
		}, ipFrontend, ipAPI, 18080, remedy.CauseAndOrConfusion},
		// Mert'in senaryolari (manifests/34, 35).
		{"protocol", map[string]string{
			"allow-api-admin": allowProto("api", `{"podSelector":{"matchLabels":{"app":"frontend"}}}`, "UDP", 18081),
		}, ipFrontend, ipAPI, 18081, remedy.CauseProtocolMismatch},
		{"target", map[string]string{
			"allow-api-admin": allow("store", `{"podSelector":{"matchLabels":{"app":"frontend"}}}`, 18081),
		}, ipFrontend, ipAPI, 18081, remedy.CauseWrongTarget},
	} {
		t.Run(sc.name, func(t *testing.T) {
			r := run(t, policies(sc.override), sc.src, sc.dst, sc.port, 2, 0)
			logResult(t, r)
			saveResult(t, sc.name, r)
			if sc.cause == "" {
				t.Skip("beklenen teshis henuz tanimli degil: yalnizca ajanin sonucu gosterildi")
			}
			if r.Decision != Apply {
				t.Fatalf("karar %s, beklenen apply\nkanit: %v\nkapi: %+v", r.Decision, r.Proposal.Evidence, r.Verdict)
			}
			if got := r.Proposal.Action.RootCause; got != sc.cause {
				t.Errorf("kok neden %s, beklenen %s\nkanit: %v", got, sc.cause, r.Proposal.Evidence)
			}
			// Kumenin dili "app": pod'un "tier" etiketi kurala girmemeli.
			if strings.Contains(r.Patch, "tier") {
				t.Errorf("yama tier etiketini kullaniyor:\n%s", r.Patch)
			}
		})
	}
}

// saveResult: AJAN_SONUC_DIZIN verilmisse ajanin sonucunu cmd/agent'in
// gunlugu gibi <dizin>/<senaryo>/1/result.json (+ patch.yaml) olarak yazar.
// cmd/metrics bu dizini cevap anahtariyla olcer (scripts/test.sh metrikler).
func saveResult(t *testing.T, name string, r Result) {
	t.Helper()
	root := os.Getenv("AJAN_SONUC_DIZIN")
	if root == "" {
		return
	}
	dir := filepath.Join(root, name, "1")
	data, err := json.MarshalIndent(r, "", "  ")
	if err == nil {
		err = os.MkdirAll(dir, 0o755)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "result.json"), append(data, '\n'), 0o644)
	}
	if err == nil && r.Patch != "" {
		err = os.WriteFile(filepath.Join(dir, "patch.yaml"), []byte(r.Patch), 0o644)
	}
	if err != nil {
		t.Fatalf("sonuc yazilamadi: %v", err)
	}
}

// logResult, ajanin bu vaka icin URETTIKLERINI basar (go test -v ile
// gorunur). Basliklar sabit; degerlerin hepsi r'den, yani ajandan geliyor.
func logResult(t *testing.T, r Result) {
	t.Helper()
	t.Logf("karar  : %s", r.Decision)
	t.Logf("teshis : %s", r.Proposal.Action.RootCause)
	for _, e := range r.Proposal.Evidence {
		t.Logf("kanit  : %s", e)
	}
	if r.Verdict != nil {
		t.Logf("kapi   : kural %d -- %s", r.Verdict.Rule, r.Verdict.Reason)
	}
	if r.Patch != "" {
		t.Logf("yama   :\n%s", r.Patch)
	}
}

// Saglam kumede dusurme: politika akisi aciyor, mudahale yok.
func TestHealthyIsNoAction(t *testing.T) {
	r := run(t, policies(nil), ipAPI, ipStore, 19090, 2, 0)
	if r.Decision != NoAction || r.Proposal.Action.RootCause != remedy.CauseNotPolicy {
		t.Fatalf("no_action/not_policy bekleniyordu: %+v", r.Proposal)
	}
}

// Hedef izole degil (hicbir politika secmiyor): dusurmeyi NetworkPolicy
// yapmiyor -- Calico-native deny senaryosunun dogru cevabi.
func TestNotIsolatedIsNoAction(t *testing.T) {
	r := run(t, policies(nil, "default-deny-ingress", "allow-store-data"), ipAPI, ipStore, 19090, 2, 0)
	if r.Decision != NoAction || !strings.Contains(r.Proposal.Action.Reason, "izole degil") {
		t.Fatalf("izole olmayan hedef icin no_action bekleniyordu: %+v", r.Proposal)
	}
}

// RST: portta dinleyen yok, politika eklemek yanlis cevap.
func TestRefusedIsNoAction(t *testing.T) {
	r := run(t, policies(nil), ipFrontend, ipAPI, 18082, 0, 3)
	if r.Decision != NoAction {
		t.Fatalf("refused icin no_action bekleniyordu: %+v", r.Proposal)
	}
}

// Hic kural yok: missing_rule ve kabul.
func TestMissingRule(t *testing.T) {
	r := run(t, policies(nil, "allow-store-data"), ipAPI, ipStore, 19090, 2, 0)
	if r.Decision != Apply || r.Proposal.Action.RootCause != remedy.CauseMissingRule {
		t.Fatalf("missing_rule/apply bekleniyordu: %s %+v", r.Decision, r.Proposal)
	}
}
