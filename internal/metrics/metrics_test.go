package metrics

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/caner/k8s-agentic-sre/internal/agent"
	"github.com/caner/k8s-agentic-sre/internal/collect"
	"github.com/caner/k8s-agentic-sre/internal/gate"
	"github.com/caner/k8s-agentic-sre/internal/generate"
	"github.com/caner/k8s-agentic-sre/internal/remedy"
	"github.com/caner/k8s-agentic-sre/internal/scenario"
)

// writeRun, ajanin yazacagi gibi bir kosu dizini olusturur.
func writeRun(t *testing.T, dir string, res agent.Result) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	if err := os.WriteFile(filepath.Join(dir, "result.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if res.Patch != "" {
		if err := os.WriteFile(filepath.Join(dir, "patch.yaml"), []byte(res.Patch), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func allow18081(t *testing.T, cause remedy.RootCause) (remedy.Action, string) {
	a := remedy.Action{Kind: remedy.KindAllowFlow, RootCause: cause, Allow: &remedy.AllowFlow{
		Namespace: "agentic-sre",
		Target:    map[string]string{"app": "api"},
		Source:    map[string]string{"app": "frontend"},
		Port:      18081,
	}}
	y, err := remedy.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	return a, string(y)
}

// TestEvaluate: uc tipik kosu.
//
//	target/1  dogru teshis, yama uygulandi, onarim dogrulandi:
//	          UPR 0, PMR 1 (bozuk kural store:18081'i acik birakiyor)
//	port/1    yanlis teshis ama ayni yama: teshis yanlis, UPR 0
//	selector/1 kapi reddetti, yama yok: kesilen akis kapali kalir, UPR 1/3
func TestEvaluate(t *testing.T) {
	bin, err := exec.LookPath("netpolicy")
	if err != nil {
		t.Skip("netpolicy PATH'te yok")
	}
	exp, err := scenario.Load("../../scenarios/expected.json")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ev, err := NewEvaluator(ctx, exp, "../../manifests", gate.Analyzer{Bin: bin})
	if err != nil {
		t.Fatal(err)
	}

	// ORNEK_DIZIN verilirse ornek kosular oraya yazilir (scripts/test.sh
	// metrikler bunlari cmd/metrics'e verir); yoksa gecici dizin.
	root := os.Getenv("ORNEK_DIZIN")
	if root == "" {
		root = t.TempDir()
	}
	seen := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	verified := seen.Add(42 * time.Second)

	act, patch := allow18081(t, remedy.CauseWrongTarget)
	res := agent.Result{Proposal: generate.Proposal{Action: act}, Patch: patch, Decision: agent.Apply,
		Execution: &agent.Execution{Restored: true, VerifiedAt: &verified}}
	res.Case = collect.Case{}
	res.Case.Flow.FirstSeen = seen
	writeRun(t, filepath.Join(root, "target", "1"), res)

	act, patch = allow18081(t, remedy.CauseMissingRule)
	writeRun(t, filepath.Join(root, "port", "1"), agent.Result{
		Proposal: generate.Proposal{Action: act}, Patch: patch, Decision: agent.Apply})

	writeRun(t, filepath.Join(root, "selector", "1"), agent.Result{
		Proposal: generate.Proposal{Action: remedy.Action{Kind: remedy.KindNoAction, RootCause: remedy.CauseMissingRule, Reason: "test"}},
		Decision: agent.Refused})

	runs, err := ev.Collect(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 3 {
		t.Fatalf("%d kosu, 3 bekleniyordu", len(runs))
	}
	got := map[string]Run{}
	for _, r := range runs {
		got[r.Scenario] = r
		t.Logf("%-8s teshis=%-17s dogru=%v upr=%.2f pmr=%d fazla=%v mttr=%v", r.Scenario, r.Got, r.Correct(), r.UPR, r.PMR(), r.Extra, r.MTTR)
	}

	tg := got["target"]
	if !tg.Correct() || tg.UPR != 0 || tg.PMR() != 1 || !tg.HasMTTR || tg.MTTR != 42*time.Second {
		t.Errorf("target: %+v", tg)
	}
	if p := got["port"]; p.Correct() || p.UPR != 0 || p.PMR() != 1 { // 18082 acik kaliyor
		t.Errorf("port: %+v", p)
	}
	sel := got["selector"]
	if sel.Correct() || len(sel.Closed) != 1 || sel.Closed[0].String() != "api -> store:19090" || sel.PMR() != 0 {
		t.Errorf("selector: %+v", sel)
	}

	s := Summarize(runs)
	if s.N != 3 || s.Correct != 1 || s.Accepted != 2 || s.MTTRCount != 1 {
		t.Errorf("ozet: %+v", s)
	}
}
