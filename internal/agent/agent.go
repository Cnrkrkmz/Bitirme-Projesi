// Package agent — kapali dongunun adimlarini tek bir vakada zincirler:
//
//	vaka -> uretici (teshis + eylem) -> sablon (YAML) -> kapi (karar)
//
// Faz 2'nin ilk surumu KURU CALISTIRMA: karar verilir ve yazilir, kumeye
// hicbir sey uygulanmaz. Uygulama, eBPF ile dogrulama ve geri alma bu
// paketin sonraki adimi; karar yapisi (Decision) o adimin girdisi olacak
// sekilde tasarlandi.
package agent

import (
	"context"
	"fmt"

	"github.com/caner/k8s-agentic-sre/internal/collect"
	"github.com/caner/k8s-agentic-sre/internal/gate"
	"github.com/caner/k8s-agentic-sre/internal/generate"
	"github.com/caner/k8s-agentic-sre/internal/remedy"
)

// Decision, bir vakanin sonucu.
type Decision string

const (
	// Apply: kapi yamayi kabul etti; kuru calistirmada uygulanmaz.
	Apply Decision = "apply"
	// NoAction: uretici mudahale etmemeye karar verdi.
	NoAction Decision = "no_action"
	// Refused: kapi yamayi reddetti. Proje Ozeti §4: red dongunun son
	// durumudur, insana devir degil; gunluge yazilir.
	Refused Decision = "refused"
)

// Result, bir vakanin butun izi. Gunluge oldugu gibi yaziliyor: sonradan
// "ajan neyi, neden yapti?" sorusu yalnizca buradan cevaplanabilmeli.
type Result struct {
	Case     collect.Case      `json:"case"`
	Proposal generate.Proposal `json:"proposal"`
	Patch    string            `json:"patch,omitempty"`
	Verdict  *gate.Verdict     `json:"verdict,omitempty"`
	Decision Decision          `json:"decision"`
}

// Pipeline, uretici ve kapiyi bir arada tutar.
type Pipeline struct {
	Gen  generate.Generator
	Gate gate.Analyzer
}

// Process, tek bir vakayi isler. snapDir, s'nin WriteDir ile yazildigi
// dizin: kapi np-guard'i o dizin uzerinde calistiriyor.
func (p Pipeline) Process(ctx context.Context, s *collect.Snapshot, snapDir string, c collect.Case) (Result, error) {
	r := Result{Case: c}
	prop, err := p.Gen.Propose(ctx, s, c)
	if err != nil {
		return r, fmt.Errorf("uretici: %w", err)
	}
	r.Proposal = prop
	if prop.Action.Kind == remedy.KindNoAction {
		r.Decision = NoAction
		return r, nil
	}

	y, err := remedy.Render(prop.Action)
	if err != nil {
		return r, fmt.Errorf("sablon: %w", err)
	}
	r.Patch = string(y)

	want := gate.Want{Src: c.Src.Workload, Dst: c.Dst.Workload, Proto: gate.TCP, Port: int(c.Flow.Dport)}
	v, err := p.Gate.Evaluate(ctx, snapDir, y, want, s.Meta.Unmodeled)
	if err != nil {
		return r, fmt.Errorf("kapi: %w", err)
	}
	r.Verdict = &v
	if v.Accept {
		r.Decision = Apply
	} else {
		r.Decision = Refused
	}
	return r, nil
}
