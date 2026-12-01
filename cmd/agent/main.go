// Command agent — kapali dongu.
//
// flowmon'un olay akisini dinler; bir akis tekrar tekrar basarisiz olunca
// kumenin snapshot'ini alir, teshis koyar, yamayi uretir, kapidan gecirir ve
// sonucu gunluge yazar. -apply verilirse kabul edilen yamayi uygular, akisin
// eBPF'te yeniden kuruldugunu dogrular, kurulmazsa geri alir.
//
//	sudo ./bin/flowmon | ./bin/agent                 # kuru calistirma: karar verir, uygulamaz
//	sudo ./bin/flowmon | ./bin/agent -apply          # kapali dongu
//	./bin/agent -observed out/observed-selector.json # kayitli bir olcumden, kuru
//
// -apply icin flowmon -failed-only ile CALISTIRILMAMALI: dogrulama, akisin
// yeniden "established" oldugunu gormeye dayaniyor.
//
// Her vaka icin gunluk dizini (varsayilan out/journal/<zaman>-<akis>/):
//
//	snapshot/      kumenin karar anindaki hali (kapi np-guard'i bunun uzerinde calistirdi)
//	result.json    vaka, teshis + kanitlar, eylem, kapi karari, uygulama sonucu
//	patch.yaml     uretilen yama (varsa)
//	previous.json  ayni adla onceden var olan politika (varsa; geri alma bunu kullanir)
//
// Guvenlik onlemleri (Proje Ozeti §3.5):
//
//   - Tetikleme esigi: tek bir dusen paket ajan calistirmaz; ayni akis
//     -threshold kez basarisiz olunca vaka acilir, -cooldown boyunca o akis
//     icin yeni vaka acilmaz.
//   - On kosul kontrolu: uygulamadan hemen once kume yeniden okunur; karar
//     verildikten sonra bir politika degistiyse ya da akis kendiliginden
//     duzeldiyse yama uygulanmaz.
//   - Deneme siniri: ayni hedef is yuku icin -max-failures basarisiz
//     denemeden (red ya da geri alma) sonra ajan o is yukune dokunmaz.
//   - Dogrulama: yama ancak akis -verify-window icinde eBPF'te yeniden
//     kurulursa yerinde kalir; kurulmazsa geri alinir.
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
	"sync"
	"time"

	"github.com/caner/k8s-agentic-sre/internal/agent"
	"github.com/caner/k8s-agentic-sre/internal/collect"
	"github.com/caner/k8s-agentic-sre/internal/flow"
	"github.com/caner/k8s-agentic-sre/internal/gate"
	"github.com/caner/k8s-agentic-sre/internal/generate"
)

type options struct {
	journal      string
	threshold    uint64
	cooldown     time.Duration
	apply        bool
	verifyWindow time.Duration
	maxFailures  int
	pipe         agent.Pipeline
	applier      agent.Applier
}

func main() {
	var o options
	observed := flag.String("observed", "", "flowmon -observed dosyasi: icindeki basarisiz akislari bir kez isle (kuru)")
	flag.StringVar(&o.journal, "journal", "out/journal", "gunluk dizini")
	flag.Uint64Var(&o.threshold, "threshold", 2, "vaka acmak icin gereken basarisiz deneme sayisi")
	flag.DurationVar(&o.cooldown, "cooldown", 2*time.Minute, "ayni akis icin iki vaka arasi en az sure")
	flag.BoolVar(&o.apply, "apply", false, "kabul edilen yamayi uygula, eBPF ile dogrula, gerekirse geri al")
	flag.DurationVar(&o.verifyWindow, "verify-window", 20*time.Second, "uygulamadan sonra akisin yeniden kurulmasi icin beklenecek sure")
	flag.IntVar(&o.maxFailures, "max-failures", 3, "bir is yuku icin en fazla basarisiz deneme (red ya da geri alma)")
	np := flag.String("netpolicy", "", "netpolicy ikilisi (bos = PATH)")
	flag.Parse()
	o.pipe = agent.Pipeline{Gen: generate.RuleBased{}, Gate: gate.Analyzer{Bin: *np}}
	o.applier = agent.Applier{Run: collect.Kubectl}

	if *observed != "" {
		if o.apply {
			fail(fmt.Errorf("-apply canli bir flowmon akisi gerektirir; -observed ile kullanilamaz"))
		}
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
// hepsini isler (kuru).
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
	w := newWorker(o, newHub())
	for _, f := range set.Flows {
		if f.Dropped+f.Refused >= o.threshold {
			w.handle(trigger{flow: f, at: time.Now()})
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

// hub, okunan her olayi o akisi bekleyen dogrulayicilara iletir. Okuma
// dongusu bir vaka islenirken de durmadan devam etmeli; yoksa dogrulama,
// beklemekte oldugu "established" olayini hic goremezdi.
type hub struct {
	mu     sync.Mutex
	subs   map[flow.Key][]chan flow.Class
	lastOK map[flow.Key]time.Time
}

func newHub() *hub {
	return &hub{subs: map[flow.Key][]chan flow.Class{}, lastOK: map[flow.Key]time.Time{}}
}

func (h *hub) publish(k flow.Key, c flow.Class) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c == flow.ClassOK {
		h.lastOK[k] = time.Now()
	}
	for _, ch := range h.subs[k] {
		select {
		case ch <- c:
		default: // dogrulayici yetismiyorsa okuma dongusu beklemez
		}
	}
}

func (h *hub) subscribe(k flow.Key) (<-chan flow.Class, func()) {
	ch := make(chan flow.Class, 32)
	h.mu.Lock()
	h.subs[k] = append(h.subs[k], ch)
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		list := h.subs[k]
		for i, c := range list {
			if c == ch {
				h.subs[k] = append(list[:i], list[i+1:]...)
				break
			}
		}
	}
}

// okSince, akis t'den sonra en az bir kez kuruldu mu.
func (h *hub) okSince(k flow.Key, t time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	last, ok := h.lastOK[k]
	return ok && last.After(t)
}

type trigger struct {
	flow      flow.Flow
	at        time.Time // vakanin acildigi an
	firstFail time.Time // akisin bu vakadaki ilk basarisiz denemesi (flowmon zamani)
}

// follow, stdin'deki flowmon akisini okur, olaylari hub'a iletir ve esigi
// asan akislar icin vakayi isciye gonderir. Isci vakalari teker teker isler.
func follow(o options) error {
	h := newHub()
	w := newWorker(o, h)
	work := make(chan trigger, 16)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for t := range work {
			w.handle(t)
		}
	}()

	flows := map[flow.Key]*flow.Flow{}
	firstFail := map[flow.Key]time.Time{}
	last := map[flow.Key]time.Time{}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	mode := "KURU CALISTIRMA"
	if o.apply {
		mode = fmt.Sprintf("UYGULAMA, dogrulama %s", o.verifyWindow)
	}
	fmt.Fprintf(os.Stderr, "agent: flowmon akisi bekleniyor (esik %d, bekleme %s, %s)\n", o.threshold, o.cooldown, mode)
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
		h.publish(k, ev.Class)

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
		if _, seen := firstFail[k]; !seen && ev.Class != flow.ClassOK {
			firstFail[k] = ev.Time
		}
		if ev.Class == flow.ClassOK || f.Dropped+f.Refused < o.threshold {
			continue
		}
		if t, ok := last[k]; ok && time.Since(t) < o.cooldown {
			continue
		}
		last[k] = time.Now()
		select {
		case work <- trigger{flow: *f, at: time.Now(), firstFail: firstFail[k]}:
		default:
			fmt.Fprintf(os.Stderr, "uyari: is kuyrugu dolu, vaka atlandi: %s -> %s:%d\n", k.Src, k.Dst, k.Dport)
		}
		delete(flows, k) // bir sonraki vaka taze sayimla baslasin
		delete(firstFail, k)
	}
	close(work)
	wg.Wait()
	return sc.Err()
}

type worker struct {
	o        options
	hub      *hub
	failures map[string]int // hedef is yuku -> basarisiz deneme sayisi
}

func newWorker(o options, h *hub) *worker {
	return &worker{o: o, hub: h, failures: map[string]int{}}
}

// handle, tek bir vakayi isler ve gunluge yazar. Hatalar ajani durdurmaz:
// kaydedilir ve siradaki vakaya gecilir.
func (w *worker) handle(t trigger) {
	f := t.flow
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute+w.o.verifyWindow)
	defer cancel()
	label := fmt.Sprintf("%s -> %s:%d", f.Src, f.Dst, f.Dport)

	dir := filepath.Join(w.o.journal, fmt.Sprintf("%s-%s-%s-%d",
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
	target := c.Dst.Workload
	if w.o.apply && w.failures[target] >= w.o.maxFailures {
		fmt.Fprintf(os.Stderr, "atlandi %s: %s icin %d basarisiz deneme, deneme siniri doldu\n", label, target, w.failures[target])
		_ = os.RemoveAll(dir)
		return
	}

	r, err := w.o.pipe.Process(ctx, s, snapDir, c)
	if err != nil {
		fmt.Fprintf(os.Stderr, "HATA %s: %v\n", label, err)
	}
	if err := writeJournal(dir, r); err != nil {
		fmt.Fprintf(os.Stderr, "HATA %s: gunluk: %v\n", label, err)
	}

	if w.o.apply && r.Decision == agent.Apply {
		w.execute(ctx, &r, s, dir, t)
		if err := writeJournal(dir, r); err != nil {
			fmt.Fprintf(os.Stderr, "HATA %s: gunluk: %v\n", label, err)
		}
	}
	if w.o.apply && (r.Decision == agent.Refused || r.Execution.Outcome() == "rolled_back" || r.Execution.Outcome() == "failed") {
		w.failures[target]++
	}
	report(os.Stdout, r, dir, w.o.apply, t)
}

// execute, on kosullari yeniden kontrol eder, yamayi uygular ve akisin
// yeniden kurulmasini bekler.
func (w *worker) execute(ctx context.Context, r *agent.Result, s *collect.Snapshot, dir string, t trigger) {
	k := t.flow.Key
	// Abonelik uygulamadan ONCE: uygulamayla dogrulama arasindaki ilk
	// "established" olayi kacmasin.
	events, cancelSub := w.hub.subscribe(k)
	defer cancelSub()

	now, err := collect.Collect(ctx, collect.Kubectl)
	switch {
	case err != nil:
		r.Skipped = "on kosul kontrolu yapilamadi: " + err.Error()
		return
	case now.PolicyFingerprint() != s.PolicyFingerprint():
		r.Skipped = "karar verildikten sonra kumedeki politikalar degisti; bir sonraki dususte yeniden karar verilecek"
		return
	case w.hub.okSince(k, t.at):
		r.Skipped = "akis kendiliginden duzeldi; mudahale gereksiz"
		return
	}

	wait := func(ctx context.Context) bool {
		vctx, cancel := context.WithTimeout(ctx, w.o.verifyWindow)
		defer cancel()
		for {
			select {
			case c := <-events:
				if c == flow.ClassOK {
					return true
				}
			case <-vctx.Done():
				return false
			}
		}
	}
	if err := w.o.applier.Execute(ctx, r, dir, wait); err != nil {
		fmt.Fprintf(os.Stderr, "HATA %s -> %s:%d: %v\n", k.Src, k.Dst, k.Dport, err)
	}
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

func report(w *os.File, r agent.Result, dir string, applyMode bool, t trigger) {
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
		switch ex := r.Execution; {
		case !applyMode:
			fmt.Fprintf(w, "   karar  : UYGULANIRDI (kuru calistirma)\n")
		case r.Skipped != "":
			fmt.Fprintf(w, "   karar  : UYGULANMADI -- %s\n", r.Skipped)
		case ex == nil:
			fmt.Fprintf(w, "   karar  : HATA (bkz. stderr)\n")
		case ex.Restored:
			fmt.Fprintf(w, "   uygula : %s/%s uygulandi\n", ex.Namespace, ex.Policy)
			fmt.Fprintf(w, "   eBPF   : akis yeniden kuruldu, uygulamadan %.1f s sonra\n", ex.VerifiedAt.Sub(ex.AppliedAt).Seconds())
			fmt.Fprintf(w, "   sonuc  : ONARILDI -- vaka acildiktan %.1f s sonra", ex.VerifiedAt.Sub(t.at).Seconds())
			if !t.firstFail.IsZero() {
				fmt.Fprintf(w, ", ilk basarisiz denemeden %.1f s sonra", ex.VerifiedAt.Sub(t.firstFail).Seconds())
			}
			fmt.Fprintln(w)
		case ex.RolledBack:
			fmt.Fprintf(w, "   uygula : %s/%s uygulandi\n", ex.Namespace, ex.Policy)
			fmt.Fprintf(w, "   eBPF   : akis %s icinde yeniden kurulmadi\n", ex.RolledBackAt.Sub(ex.AppliedAt).Round(time.Second))
			fmt.Fprintf(w, "   sonuc  : GERI ALINDI -- yama kaldirildi, kume uygulamadan onceki halinde\n")
		default:
			fmt.Fprintf(w, "   sonuc  : HATA -- %s\n", ex.Error)
		}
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
