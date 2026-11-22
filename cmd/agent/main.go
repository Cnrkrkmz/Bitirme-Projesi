// Command agent — kapali dongunun kuru calistirma surumu.
//
// flowmon'un olay akisini dinler; bir akis tekrar tekrar basarisiz olunca
// kumenin snapshot'ini alir, teshis koyar, yamayi uretir, kapidan gecirir ve
// sonucu gunluge yazar. Kumeye HICBIR SEY uygulamaz.
//
//	sudo ./bin/flowmon -failed-only | ./bin/agent
//	./bin/agent -observed out/observed-selector.json      # kayitli bir olcumden tek sefer
//
// Her vaka icin gunluk dizini (varsayilan out/journal/<zaman>-<akis>/):
//
//	snapshot/    kumenin o anki hali (kapi np-guard'i bunun uzerinde calistirdi)
//	result.json  vaka, teshis + kanitlar, eylem, kapi karari
//	patch.yaml   uretilen yama (varsa)
//
// Tetikleme (Proje Ozeti §3.5, "debounce"): tek bir dusen paket ajan
// calistirmaz. Ayni akis -threshold kez basarisiz olunca vaka acilir; ayni
// akis icin -cooldown dolana kadar yeni vaka acilmaz.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/caner/k8s-agentic-sre/internal/agent"
	"github.com/caner/k8s-agentic-sre/internal/collect"
	"github.com/caner/k8s-agentic-sre/internal/flow"
	"github.com/caner/k8s-agentic-sre/internal/gate"
	"github.com/caner/k8s-agentic-sre/internal/generate"
)

type options struct {
	journal   string
	threshold uint64
	cooldown  time.Duration
	pipe      agent.Pipeline
}

func main() {
	var o options
	observed := flag.String("observed", "", "flowmon -observed dosyasi: icindeki basarisiz akislari bir kez isle")
	flag.StringVar(&o.journal, "journal", "out/journal", "gunluk dizini")
	flag.Uint64Var(&o.threshold, "threshold", 2, "vaka acmak icin gereken basarisiz deneme sayisi")
	flag.DurationVar(&o.cooldown, "cooldown", 2*time.Minute, "ayni akis icin iki vaka arasi en az sure")
	np := flag.String("netpolicy", "", "netpolicy ikilisi (bos = PATH)")
	flag.Parse()
	o.pipe = agent.Pipeline{Gen: generate.RuleBased{}, Gate: gate.Analyzer{Bin: *np}}

	if *observed != "" {
		if err := runObserved(o, *observed); err != nil {
			fail(err)
		}
		return
	}
	if err := follow(o); err != nil {
		fail(err)
	}
}

// runObserved, kayitli bir gozlenen akis kumesindeki basarisiz akislarin
// hepsini tek bir snapshot'a karsi isler.
func runObserved(o options, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var set struct {
		Flows []flow.Flow `json:"flows"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return fmt.Errorf("%s cozulemedi: %w", path, err)
	}
	for _, f := range set.Flows {
		if f.Dropped+f.Refused >= o.threshold {
			handle(o, f)
		}
	}
	return nil
}

// event, flowmon'un JSONL satirinin bize gereken kismi.
type event struct {
	Time  time.Time  `json:"time"`
	Class flow.Class `json:"class"`
	Src   string     `json:"src"`
	Dst   string     `json:"dst"`
	Dport uint16     `json:"dport"`
	Comm  string     `json:"comm"`
}

// follow, stdin'deki flowmon akisini okur ve esigi asan akislar icin vaka acar.
func follow(o options) error {
	flows := map[flow.Key]*flow.Flow{}
	last := map[flow.Key]time.Time{}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	fmt.Fprintf(os.Stderr, "agent: flowmon akisi bekleniyor (esik %d, bekleme %s, KURU CALISTIRMA)\n",
		o.threshold, o.cooldown)
	for sc.Scan() {
		var ev event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue // flowmon'un ozet satirlari vb.
		}
		src, err1 := netip.ParseAddr(ev.Src)
		dst, err2 := netip.ParseAddr(ev.Dst)
		if err1 != nil || err2 != nil {
			continue
		}
		k := flow.Key{Src: src, Dst: dst, Dport: ev.Dport}
		f, ok := flows[k]
		if !ok {
			f = &flow.Flow{Key: k, FirstSeen: ev.Time}
			flows[k] = f
		}
		f.LastSeen, f.Comm = ev.Time, ev.Comm
		switch ev.Class {
		case flow.ClassOK:
			f.Established++
		case flow.ClassDropped:
			f.Dropped++
		case flow.ClassRefused:
			f.Refused++
		}
		if ev.Class == flow.ClassOK || f.Dropped+f.Refused < o.threshold {
			continue
		}
		if t, ok := last[k]; ok && time.Since(t) < o.cooldown {
			continue
		}
		last[k] = time.Now()
		handle(o, *f)
		delete(flows, k) // bir sonraki vaka taze sayimla baslasin
	}
	return sc.Err()
}

// handle, tek bir akis icin snapshot alir, boru hattini calistirir ve
// gunluge yazar. Hatalar ajan durdurmaz: kaydedilir ve siradaki olaya gecilir.
func handle(o options, f flow.Flow) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	label := fmt.Sprintf("%s -> %s:%d", f.Src, f.Dst, f.Dport)

	dir := filepath.Join(o.journal, fmt.Sprintf("%s-%s-%s-%d",
		time.Now().UTC().Format("20060102T150405Z"),
		strings.ReplaceAll(f.Src.String(), ":", "_"), strings.ReplaceAll(f.Dst.String(), ":", "_"), f.Dport))
	snapDir := filepath.Join(dir, "snapshot")

	s, err := collect.Collect(ctx, collect.Kubectl)
	if err == nil {
		err = s.WriteDir(snapDir)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "HATA %s: snapshot: %v\n", label, err)
		return
	}
	c, err := s.BuildCase(f)
	if err != nil {
		fmt.Fprintf(os.Stderr, "atlandi %s: %v\n", label, err)
		_ = os.RemoveAll(dir)
		return
	}
	r, err := o.pipe.Process(ctx, s, snapDir, c)
	if err != nil {
		fmt.Fprintf(os.Stderr, "HATA %s: %v\n", label, err)
	}
	if err := writeJournal(dir, r); err != nil {
		fmt.Fprintf(os.Stderr, "HATA %s: gunluk: %v\n", label, err)
	}
	report(os.Stdout, r, dir)
}

func writeJournal(dir string, r agent.Result) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "result.json"), append(data, '\n'), 0o644); err != nil {
		return err
	}
	if r.Patch != "" {
		return os.WriteFile(filepath.Join(dir, "patch.yaml"), []byte(r.Patch), 0o644)
	}
	return nil
}

func report(w *os.File, r agent.Result, dir string) {
	c, a := r.Case, r.Proposal.Action
	fmt.Fprintf(w, "\n== %s -> %s:%d   (dropped=%d refused=%d)\n",
		c.Src.Workload, c.Dst.Workload, c.Flow.Dport, c.Flow.Dropped, c.Flow.Refused)
	fmt.Fprintf(w, "   teshis : %s\n", a.RootCause)
	for _, e := range r.Proposal.Evidence {
		fmt.Fprintf(w, "            - %s\n", e)
	}
	switch r.Decision {
	case agent.NoAction:
		fmt.Fprintf(w, "   karar  : MUDAHALE YOK -- %s\n", a.Reason)
	case agent.Apply:
		fmt.Fprintf(w, "   eylem  : %s %v -> %v:%d\n", a.Kind, a.Allow.Source, a.Allow.Target, a.Allow.Port)
		fmt.Fprintf(w, "   kapi   : KABUL (kural %d) -- %s\n", r.Verdict.Rule, r.Verdict.Reason)
		fmt.Fprintf(w, "   karar  : UYGULANIRDI (kuru calistirma)\n")
	case agent.Refused:
		fmt.Fprintf(w, "   eylem  : %s\n", a.Kind)
		fmt.Fprintf(w, "   kapi   : RED (kural %d) -- %s\n", r.Verdict.Rule, r.Verdict.Reason)
		fmt.Fprintf(w, "   karar  : REDDEDILDI, gunluge yazildi\n")
	default:
		fmt.Fprintf(w, "   karar  : HATA (bkz. stderr)\n")
	}
	if r.Verdict != nil {
		for _, wn := range r.Verdict.Warnings {
			fmt.Fprintf(w, "   uyari  : %s\n", wn)
		}
	}
	fmt.Fprintf(w, "   gunluk : %s\n", dir)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "HATA:", err)
	os.Exit(1)
}
