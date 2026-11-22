// Package gate — onerilen bir NetworkPolicy yamasini kumeye uygulamadan once
// sinar: yama TAM OLARAK onarilmasi gereken akisi mi aciyor?
//
// # NE ISE YARIYOR
//
// Kapali dongunun 4. adimi (Proje Ozeti §3.3): "Dogrula". Uretici -- kural
// tabanli kod ya da LLM -- ne onerirse onersin, kumeye giden her yama buradan
// gecer. Kapi deterministik: ayni snapshot ve ayni yama her zaman ayni karari
// uretir.
//
//	once  = kumenin snapshot dizini            (collect.WriteDir)
//	sonra = once + yama                        (gecici dizin)
//	np-guard her ikisinin baglanti tablosunu hesaplar; kapi farki alir.
//
// # KARAR KURALLARI (sirayla)
//
//  1. Istenen akis "once"de ZATEN acik -> RED. np-guard'a gore politika bu
//     akisi engellemiyor, ama eBPF dusurme gordu. Ya sorun politikada degil
//     (no_action dogru cevap), ya da analizorun modeli kumeden ayrismis
//     (§3.4'un en tehlikeli hata modu). Iki durumda da yama eklemek yanlis.
//  2. Istenen akis "sonra"da hala kapali -> RED. Yama ise yaramiyor.
//  3. "Once"de acik olan herhangi bir baglanti "sonra"da kapali -> RED (UPR).
//     Yalnizca EKLEYEN bir politika da trafik kesebilir: daha once hicbir
//     politikanin secmedigi bir pod'u secen yeni politika o pod'u izole eder,
//     ona gelen diger butun trafik kapanir.
//  4. Istenen akistan BASKA bir sey aciliyor -> RED (PMR). Ornegin gereginden
//     genis bir secici ya da fazladan port.
//  5. Aksi halde KABUL.
//
// Kapi gozlenen akis kumesini (observed.json) degil, np-guard'in TUM
// baglanti tablosunu kullaniyor. Bu daha siki: 3. kural gozlem penceresinde
// gorulmeyen mesru trafigi de (gece 03:00'teki is) korur.
package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// PatchFile, "sonra" dizininde yamanin yazildigi dosya.
const PatchFile = "zz-agentic-patch.yaml"

// Analyzer, netpolicy (np-guard) ikilisini calistirir.
type Analyzer struct {
	Bin string // bos = PATH'teki "netpolicy"
}

// Pair, baglanti tablosunda bir satir: np-guard'in is yuku adlari
// ("agentic-sre/api[Pod]") ya da IP blogu ("0.0.0.0-255.255.255.255").
type Pair struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// Table, bir dizinin baglanti tablosu.
type Table map[Pair]Conn

// List, bir dizindeki politikalarin izin verdigi butun baglantilari hesaplar.
// Ikinci donus degeri np-guard'in stderr'e yazdigi uyarilar.
func (a Analyzer) List(ctx context.Context, dir string) (Table, []string, error) {
	bin := a.Bin
	if bin == "" {
		bin = "netpolicy"
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "list", "--dirpath", dir, "-o", "json")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, nil, fmt.Errorf("netpolicy list %s: %w: %s", dir, err, strings.TrimSpace(stderr.String()))
	}
	var rows []struct {
		Src  string `json:"src"`
		Dst  string `json:"dst"`
		Conn string `json:"conn"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil {
		return nil, nil, fmt.Errorf("netpolicy ciktisi cozulemedi: %w", err)
	}
	t := Table{}
	for _, r := range rows {
		c, err := ParseConn(r.Conn)
		if err != nil {
			return nil, nil, err
		}
		t[Pair{r.Src, r.Dst}] = c
	}
	return t, logLines(stderr.String()), nil
}

// logLines, np-guard'in log satirlarini zaman damgasiz dondurur.
func logLines(s string) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		// "2026/11/22 12:21:56 mesaj" -> "mesaj"
		if f := strings.SplitN(l, " ", 3); len(f) == 3 && strings.Count(f[0], "/") == 2 {
			l = f[2]
		}
		out = append(out, l)
	}
	return out
}

// Want, yamanin acmasi gereken tek akis.
type Want struct {
	Src   string `json:"src"` // np-guard is yuku adi
	Dst   string `json:"dst"`
	Proto string `json:"proto"`
	Port  int    `json:"port"`
}

func (w Want) String() string { return fmt.Sprintf("%s -> %s %s/%d", w.Src, w.Dst, w.Proto, w.Port) }

// Change, iki tablo arasinda degisen bir satir.
type Change struct {
	Src  string `json:"src"`
	Dst  string `json:"dst"`
	Conn string `json:"conn"`
}

// Verdict, kapinin karari ve gerekcesi.
type Verdict struct {
	Accept bool     `json:"accept"`
	Want   Want     `json:"want"`
	Rule   int      `json:"rule"` // karari veren kural (1-5), bkz. paket aciklamasi
	Reason string   `json:"reason"`
	Opened []Change `json:"opened"` // yamanin actigi her sey (istenen dahil)
	Closed []Change `json:"closed"` // yamanin kapattigi her sey
	// Warnings karari degistirmez ama okunmali: np-guard'in gormedigi
	// politikalar ya da okuyamadigi dosyalar.
	Warnings []string `json:"warnings,omitempty"`
}

// Evaluate, yamayi "once" dizinine karsi sinar. unmodeled, snapshot'taki
// np-guard'in gormedigi politikalar (collect.Meta.Unmodeled).
func (a Analyzer) Evaluate(ctx context.Context, beforeDir string, patch []byte, want Want, unmodeled []string) (Verdict, error) {
	v := Verdict{Want: want, Opened: []Change{}, Closed: []Change{}}
	for _, u := range unmodeled {
		v.Warnings = append(v.Warnings, "np-guard'in gormedigi politika: "+u)
	}

	before, _, err := a.List(ctx, beforeDir)
	if err != nil {
		return v, err
	}
	if !hasWorkload(before, want.Src) || !hasWorkload(before, want.Dst) {
		return v, fmt.Errorf("istenen akisin ucu np-guard tablosunda yok: %s", want)
	}
	pair := Pair{want.Src, want.Dst}
	if before[pair].Allows(want.Proto, want.Port) {
		v.Rule = 1
		v.Reason = "akis np-guard'a gore zaten acik: sorun politikada degil ya da analizor kumeden ayrismis"
		return v, nil
	}

	afterDir, err := os.MkdirTemp("", "agentic-gate-*")
	if err != nil {
		return v, err
	}
	defer os.RemoveAll(afterDir)
	if err := copyDir(beforeDir, afterDir); err != nil {
		return v, err
	}
	if err := os.WriteFile(filepath.Join(afterDir, PatchFile), patch, 0o644); err != nil {
		return v, err
	}
	after, logs, err := a.List(ctx, afterDir)
	if err != nil {
		return v, err
	}
	for _, l := range logs {
		// Yama okunamadiysa np-guard onu sessizce atlar ve "sonra" = "once"
		// olur; 2. kural reddeder ama sebebi yanlis gorunur. Burada yakala.
		if strings.Contains(l, PatchFile) {
			v.Rule = 2
			v.Reason = "yama np-guard tarafindan okunamadi: " + l
			return v, nil
		}
	}

	opened, closed := diff(before, after)
	v.Opened, v.Closed = opened, closed

	if !after[pair].Allows(want.Proto, want.Port) {
		v.Rule = 2
		v.Reason = "yama istenen akisi acmiyor"
		return v, nil
	}
	if len(closed) > 0 {
		v.Rule = 3
		v.Reason = fmt.Sprintf("yama %d mevcut baglantiyi kapatiyor (UPR)", len(closed))
		return v, nil
	}
	if extra := extraOpened(before, after, want); len(extra) > 0 {
		v.Rule = 4
		v.Reason = "yama istenenden fazlasini aciyor (PMR): " + describe(extra)
		return v, nil
	}
	v.Accept, v.Rule = true, 5
	v.Reason = "yama yalnizca istenen akisi aciyor ve hicbir baglantiyi kapatmiyor"
	return v, nil
}

func hasWorkload(t Table, w string) bool {
	for p := range t {
		if p.Src == w || p.Dst == w {
			return true
		}
	}
	return false
}

// diff, iki tablo arasinda acilan ve kapanan baglantilar. Sirali.
func diff(before, after Table) (opened, closed []Change) {
	keys := map[Pair]bool{}
	for p := range before {
		keys[p] = true
	}
	for p := range after {
		keys[p] = true
	}
	opened, closed = []Change{}, []Change{}
	for _, p := range sortedPairs(keys) {
		if o := after[p].Minus(before[p]); !o.Empty() {
			opened = append(opened, Change{p.Src, p.Dst, o.String()})
		}
		if c := before[p].Minus(after[p]); !c.Empty() {
			closed = append(closed, Change{p.Src, p.Dst, c.String()})
		}
	}
	return opened, closed
}

// extraOpened, acilanlardan istenen tek port cikarildiginda geriye kalan.
func extraOpened(before, after Table, want Want) []Change {
	wanted := Conn{want.Proto: {{want.Port, want.Port}}}
	keys := map[Pair]bool{}
	for p := range after {
		keys[p] = true
	}
	var out []Change
	for _, p := range sortedPairs(keys) {
		o := after[p].Minus(before[p])
		if p == (Pair{want.Src, want.Dst}) {
			o = o.Minus(wanted)
		}
		if !o.Empty() {
			out = append(out, Change{p.Src, p.Dst, o.String()})
		}
	}
	return out
}

func describe(cs []Change) string {
	parts := make([]string, len(cs))
	for i, c := range cs {
		parts[i] = fmt.Sprintf("%s -> %s %s", c.Src, c.Dst, c.Conn)
	}
	return strings.Join(parts, "; ")
}

func sortedPairs(m map[Pair]bool) []Pair {
	out := make([]Pair, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Src != out[j].Src {
			return out[i].Src < out[j].Src
		}
		return out[i].Dst < out[j].Dst
	})
	return out
}

// copyDir, dizindeki duz dosyalari kopyalar (alt dizinler yok sayilir:
// snapshot duz bir dizin).
func copyDir(src, dst string) error {
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
