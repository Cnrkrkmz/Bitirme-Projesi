// apply_test.go — uygulama ve geri almayi sahte bir kubectl ile sinar:
// hangi komutlar, hangi sirayla, hangi durumda calisiyor.
package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caner/k8s-agentic-sre/internal/remedy"
)

type fakeKubectl struct {
	calls    []string
	existing string // bos degilse "get" bu nesneyi dondurur
}

func (f *fakeKubectl) run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	if args[0] == "get" {
		if f.existing == "" {
			return nil, errors.New(`Error from server (NotFound): networkpolicies "x" not found`)
		}
		return []byte(f.existing), nil
	}
	return nil, nil
}

func acceptedResult(t *testing.T, dir string) *Result {
	t.Helper()
	a := remedy.Action{Kind: remedy.KindAllowFlow, RootCause: remedy.CauseSelectorMismatch,
		Allow: &remedy.AllowFlow{Namespace: "agentic-sre", Port: 19090,
			Source: map[string]string{"app": "api"}, Target: map[string]string{"app": "store"}}}
	y, err := remedy.Render(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "patch.yaml"), y, 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Result{Decision: Apply, Patch: string(y)}
	r.Proposal.Action = a
	return r
}

func execute(t *testing.T, k *fakeKubectl, restored bool) (*Result, string) {
	t.Helper()
	dir := t.TempDir()
	r := acceptedResult(t, dir)
	err := Applier{Run: k.run}.Execute(context.Background(), r, dir, func(context.Context) bool { return restored })
	if err != nil {
		t.Fatal(err)
	}
	return r, dir
}

func TestRestoredKeepsPolicy(t *testing.T) {
	k := &fakeKubectl{}
	r, _ := execute(t, k, true)
	if r.Execution.Outcome() != "restored" {
		t.Fatalf("sonuc %q", r.Execution.Outcome())
	}
	if len(k.calls) != 2 || !strings.HasPrefix(k.calls[1], "apply -f ") {
		t.Fatalf("beklenen: get + apply, olan: %v", k.calls)
	}
}

// Akis geri gelmedi ve politika daha once yoktu: geri alma onu siler.
func TestNotRestoredDeletesNewPolicy(t *testing.T) {
	k := &fakeKubectl{}
	r, _ := execute(t, k, false)
	if r.Execution.Outcome() != "rolled_back" {
		t.Fatalf("sonuc %q", r.Execution.Outcome())
	}
	last := k.calls[len(k.calls)-1]
	if !strings.HasPrefix(last, "delete networkpolicies.networking.k8s.io "+r.Execution.Policy) {
		t.Fatalf("son komut silme olmaliydi: %v", k.calls)
	}
}

// Ayni adla bir politika vardi: geri alma onu sunucu alanlari temizlenmis
// haliyle geri yukler, silmez.
func TestNotRestoredRestoresPrevious(t *testing.T) {
	k := &fakeKubectl{existing: `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy",
		"metadata":{"name":"x","namespace":"agentic-sre","resourceVersion":"123","uid":"u-1",
		"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{}"}},"spec":{"podSelector":{}}}`}
	r, dir := execute(t, k, false)
	if !r.Execution.HadPrevious || r.Execution.Outcome() != "rolled_back" {
		t.Fatalf("beklenmeyen: %+v", r.Execution)
	}
	last := k.calls[len(k.calls)-1]
	if last != "apply -f "+filepath.Join(dir, "restore.json") {
		t.Fatalf("son komut restore.json uygulamasi olmaliydi: %v", k.calls)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "restore.json"))
	for _, gone := range []string{"resourceVersion", "uid", "last-applied-configuration"} {
		if strings.Contains(string(data), gone) {
			t.Errorf("restore.json %q tasimamali:\n%s", gone, data)
		}
	}
}

func TestOnlyAcceptedAllowFlowIsApplied(t *testing.T) {
	k := &fakeKubectl{}
	r := &Result{Decision: Refused}
	if err := (Applier{Run: k.run}).Execute(context.Background(), r, t.TempDir(), nil); err == nil || len(k.calls) != 0 {
		t.Fatalf("reddedilen karar uygulanmamali: err=%v calls=%v", err, k.calls)
	}
}
