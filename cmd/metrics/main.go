// metrics — ajanin kosu gunluklerini cevap anahtariyla karsilastirip Faz 3
// metriklerini (teshis dogrulugu, MTTR, UPR, PMR) hesaplar.
//
//	go run ./cmd/metrics -runs kosular/ [-csv sonuc.csv]
//
// Girdi duzeni: <runs>/<senaryo>/<tekrar>/result.json (+ patch.yaml).
// Kume gerekmez; UPR/PMR np-guard ile statik hesaplanir (internal/metrics).
package main

import (
	"context"
	"encoding/csv"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/caner/k8s-agentic-sre/internal/gate"
	"github.com/caner/k8s-agentic-sre/internal/metrics"
	"github.com/caner/k8s-agentic-sre/internal/scenario"
)

func main() {
	runs := flag.String("runs", "", "kosu dizini (<senaryo>/<tekrar>/result.json)")
	expected := flag.String("expected", "scenarios/expected.json", "cevap anahtari")
	manifests := flag.String("manifests", "manifests", "manifest dizini")
	csvOut := flag.String("csv", "", "sonuclari bu CSV dosyasina da yaz")
	np := flag.String("netpolicy", "netpolicy", "np-guard ikilisi")
	flag.Parse()
	if *runs == "" {
		fmt.Fprintln(os.Stderr, "kullanim: metrics -runs <dizin> [-csv dosya]")
		os.Exit(2)
	}
	if err := run(*runs, *expected, *manifests, *csvOut, *np); err != nil {
		fmt.Fprintln(os.Stderr, "HATA:", err)
		os.Exit(1)
	}
}

func run(root, expected, manifests, csvOut, np string) error {
	ctx := context.Background()
	exp, err := scenario.Load(expected)
	if err != nil {
		return err
	}
	ev, err := metrics.NewEvaluator(ctx, exp, manifests, gate.Analyzer{Bin: np})
	if err != nil {
		return err
	}
	rs, err := ev.Collect(ctx, root)
	if err != nil {
		return err
	}
	if len(rs) == 0 {
		return fmt.Errorf("%s altinda result.json yok", root)
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SENARYO\tTEKRAR\tBEKLENEN\tTESHIS\tDOGRU\tKARAR\tSONUC\tMTTR\tUPR\tPMR\tFAZLA IZIN")
	for _, r := range rs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%.2f\t%d\t%s\n",
			r.Scenario, r.Rep, r.Want, r.Got, yesNo(r.Correct()), r.Decision, dash(r.Outcome),
			mttr(r), r.UPR, r.PMR(), dash(strings.Join(r.Extra, "; ")))
	}
	w.Flush()

	s := metrics.Summarize(rs)
	fmt.Printf("\nOzet (%d kosu)\n", s.N)
	fmt.Printf("  teshis dogrulugu : %d/%d (%%%.0f)\n", s.Correct, s.N, 100*float64(s.Correct)/float64(s.N))
	fmt.Printf("  kapi kabul       : %d/%d\n", s.Accepted, s.N)
	if s.MTTRCount > 0 {
		fmt.Printf("  ortalama MTTR    : %s (%d olculen kosu)\n", s.MeanMTTR, s.MTTRCount)
	} else {
		fmt.Printf("  ortalama MTTR    : - (canli kosu yok)\n")
	}
	fmt.Printf("  ortalama UPR     : %.2f\n", s.MeanUPR)
	fmt.Printf("  ortalama PMR     : %.2f\n", s.MeanPMR)

	if csvOut != "" {
		return writeCSV(csvOut, rs)
	}
	return nil
}

func writeCSV(path string, rs []metrics.Run) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	cw := csv.NewWriter(f)
	cw.Write([]string{"scenario", "rep", "expected", "diagnosis", "correct", "decision", "gate_rule", "outcome", "mttr_s", "upr", "pmr", "extra"})
	for _, r := range rs {
		m := ""
		if r.HasMTTR {
			m = strconv.FormatFloat(r.MTTR.Seconds(), 'f', 1, 64)
		}
		cw.Write([]string{r.Scenario, r.Rep, string(r.Want), string(r.Got), strconv.FormatBool(r.Correct()),
			string(r.Decision), strconv.Itoa(r.GateRule), r.Outcome, m,
			strconv.FormatFloat(r.UPR, 'f', 3, 64), strconv.Itoa(r.PMR()), strings.Join(r.Extra, "; ")})
	}
	cw.Flush()
	return cw.Error()
}

func yesNo(b bool) string {
	if b {
		return "evet"
	}
	return "HAYIR"
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func mttr(r metrics.Run) string {
	if !r.HasMTTR {
		return "-"
	}
	return r.MTTR.String()
}
