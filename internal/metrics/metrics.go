// Package metrics — Faz 3'un metrik hesaplayicisi (Proje Ozeti §8).
//
// # NE ISE YARIYOR
//
// Ajan her vakada bir dizine result.json (ve kabul ettiyse patch.yaml)
// yazar. Bu paket o dizinleri cevap anahtariyla (scenarios/expected.json)
// karsilastirip her kosu icin su sayilari cikarir:
//
//	Teshis   ajanin kok nedeni anahtardakiyle ayni mi
//	MTTR     akisin ilk gorulmesinden (first_seen) eBPF'in onarimi
//	         dogruladigi ana (verified_at) kadar gecen sure; yalnizca
//	         canli kosuda, uygulama modunda dolu
//	UPR      Under-Permission: onarimdan sonra KAPALI kalan mesru akislarin
//	         orani (0 = hepsi acik). Ajan bir seyi kirdiysa ya da
//	         onaramadiysa > 0
//	PMR      Over-Permission: onarimdan sonra saglam kumede OLMAYAN izinlerin
//	         sayisi (kaynak/hedef cifti basina). Ajanin actigi fazlalar VE
//	         kumede birakilan bozuk kurallar buraya duser
//
// # KUMESIZ HESAP
//
// UPR ve PMR np-guard ile statik hesaplaniyor: senaryonun bozuk kumesi
// (scenario.Compose) + ajanin yamasi tek dizine konup izin tablosu cikariliyor,
// sonra saglam kumenin tablosuyla karsilastiriliyor. Boylece metrikler
// kume olmadan, ajanin gunlugunden tekrar uretilebiliyor.
//
// # GIRDI DUZENI
//
//	<kosular>/<senaryo>/<tekrar>/result.json   (+ patch.yaml)
//
// Senaryo adi ust dizinden okunur; ayni senaryonun birden cok tekrari olabilir.
package metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/caner/k8s-agentic-sre/internal/agent"
	"github.com/caner/k8s-agentic-sre/internal/gate"
	"github.com/caner/k8s-agentic-sre/internal/remedy"
	"github.com/caner/k8s-agentic-sre/internal/scenario"
)

// Run, tek bir kosunun olculmus sonucu.
type Run struct {
	Scenario string
	Rep      string // tekrar dizininin adi
	Want     remedy.RootCause
	Got      remedy.RootCause
	Decision agent.Decision
	GateRule int    // 0 = kapiya gelmedi
	Outcome  string // restored | rolled_back | failed | "" (uygulanmadi)
	Patched  bool   // yama kumeye konmus sayildi mi (PMR/UPR hesabinda)
	MTTR     time.Duration
	HasMTTR  bool
	Closed   []scenario.Flow // kapali kalan mesru akislar
	Extra    []string        // saglam kumede olmayan izinler: "src -> dst: TCP 18081"
	UPR      float64
}

// Correct, teshis dogru mu.
func (r Run) Correct() bool { return r.Got == r.Want }

// PMR, fazla izin sayisi.
func (r Run) PMR() int { return len(r.Extra) }

// Evaluator, anahtari ve saglam kumenin izin tablosunu bir kez hazirlar.
type Evaluator struct {
	Exp       *scenario.Expected
	Manifests string
	Gate      gate.Analyzer
	baseline  gate.Table
}

// NewEvaluator, saglam kumenin tablosunu np-guard'la hesaplar.
func NewEvaluator(ctx context.Context, exp *scenario.Expected, manifests string, an gate.Analyzer) (*Evaluator, error) {
	tmp, err := os.MkdirTemp("", "metrics-base-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := scenario.Compose(manifests, tmp, nil); err != nil {
		return nil, err
	}
	t, _, err := an.List(ctx, tmp)
	if err != nil {
		return nil, fmt.Errorf("saglam kume: %w", err)
	}
	return &Evaluator{Exp: exp, Manifests: manifests, Gate: an, baseline: t}, nil
}

// Collect, kosular dizinindeki butun result.json'lari degerlendirir.
func (e *Evaluator) Collect(ctx context.Context, root string) ([]Run, error) {
	var dirs []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && d.Name() == "result.json" {
			dirs = append(dirs, filepath.Dir(p))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(dirs)
	var runs []Run
	for _, d := range dirs {
		rel, _ := filepath.Rel(root, d)
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if len(parts) < 2 {
			return nil, fmt.Errorf("%s: beklenen duzen <senaryo>/<tekrar>/result.json", d)
		}
		r, err := e.Evaluate(ctx, parts[0], parts[len(parts)-1], d)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d, err)
		}
		runs = append(runs, r)
	}
	return runs, nil
}

// Evaluate, tek bir kosu dizinini olcer.
func (e *Evaluator) Evaluate(ctx context.Context, name, rep, dir string) (Run, error) {
	sc, ok := e.Exp.Find(name)
	if !ok {
		return Run{}, fmt.Errorf("senaryo %q cevap anahtarinda yok", name)
	}
	data, err := os.ReadFile(filepath.Join(dir, "result.json"))
	if err != nil {
		return Run{}, err
	}
	var res agent.Result
	if err := json.Unmarshal(data, &res); err != nil {
		return Run{}, fmt.Errorf("result.json: %w", err)
	}

	r := Run{
		Scenario: name, Rep: rep, Want: sc.Cause,
		Got:      res.Proposal.Action.RootCause,
		Decision: res.Decision,
		Outcome:  res.Execution.Outcome(),
	}
	if res.Verdict != nil {
		r.GateRule = res.Verdict.Rule
	}
	if x := res.Execution; x != nil && x.Restored && x.VerifiedAt != nil && !res.Case.Flow.FirstSeen.IsZero() {
		r.MTTR, r.HasMTTR = x.VerifiedAt.Sub(res.Case.Flow.FirstSeen), true
	}

	// Yama kumede mi? Kapi kabul ettiyse ve geri alinmadiysa evet. Canli
	// kosu yoksa (Execution bos) "kabul edildi = uygulandi" sayiyoruz.
	patch := filepath.Join(dir, "patch.yaml")
	_, statErr := os.Stat(patch)
	r.Patched = res.Decision == agent.Apply && statErr == nil &&
		res.Skipped == "" && (res.Execution == nil || !res.Execution.RolledBack)

	tmp, err := os.MkdirTemp("", "metrics-run-")
	if err != nil {
		return Run{}, err
	}
	defer os.RemoveAll(tmp)
	if err := scenario.Compose(e.Manifests, tmp, &sc); err != nil {
		return Run{}, err
	}
	if r.Patched {
		b, err := os.ReadFile(patch)
		if err != nil {
			return Run{}, err
		}
		if err := os.WriteFile(filepath.Join(tmp, "zz-agent-patch.yaml"), b, 0o644); err != nil {
			return Run{}, err
		}
	}
	after, _, err := e.Gate.List(ctx, tmp)
	if err != nil {
		return Run{}, fmt.Errorf("onarim sonrasi kume: %w", err)
	}

	for _, f := range e.Exp.Legit {
		if !after[e.pair(f)].Allows(gate.TCP, f.Port) {
			r.Closed = append(r.Closed, f)
		}
	}
	r.UPR = float64(len(r.Closed)) / float64(len(e.Exp.Legit))
	for p, c := range after {
		if extra := c.Minus(e.baseline[p]); !extra.Empty() {
			r.Extra = append(r.Extra, fmt.Sprintf("%s -> %s: %s", short(p.Src), short(p.Dst), extra))
		}
	}
	sort.Strings(r.Extra)
	return r, nil
}

func (e *Evaluator) pair(f scenario.Flow) gate.Pair {
	return gate.Pair{Src: e.Exp.Namespace + "/" + f.Src + "[Pod]", Dst: e.Exp.Namespace + "/" + f.Dst + "[Pod]"}
}

// short: "agentic-sre/frontend[Pod]" -> "frontend".
func short(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSuffix(s, "[Pod]")
}

// Summary, butun kosularin toplami.
type Summary struct {
	N, Correct, Accepted, Restored int
	MeanMTTR                       time.Duration
	MTTRCount                      int
	MeanUPR, MeanPMR               float64
}

// Summarize, kosulari toplar.
func Summarize(runs []Run) Summary {
	var s Summary
	var mttr time.Duration
	for _, r := range runs {
		s.N++
		if r.Correct() {
			s.Correct++
		}
		if r.Decision == agent.Apply {
			s.Accepted++
		}
		if r.Outcome == "restored" {
			s.Restored++
		}
		if r.HasMTTR {
			mttr += r.MTTR
			s.MTTRCount++
		}
		s.MeanUPR += r.UPR
		s.MeanPMR += float64(r.PMR())
	}
	if s.N > 0 {
		s.MeanUPR /= float64(s.N)
		s.MeanPMR /= float64(s.N)
	}
	if s.MTTRCount > 0 {
		s.MeanMTTR = mttr / time.Duration(s.MTTRCount)
	}
	return s
}
