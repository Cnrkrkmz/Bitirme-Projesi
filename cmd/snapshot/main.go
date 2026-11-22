// Command snapshot — kumenin o anki pod/namespace/NetworkPolicy halini bir
// dizine doker; istenirse gozlenen akislardan vaka uretir.
//
//	./bin/snapshot -o out/snap
//	./bin/snapshot -o out/snap -observed out/observed-selector.json > cases.jsonl
//
// Kapali dongunun 2. adiminin (Topla) komut satiri ucu. Dizin np-guard'a
// (bin/gate) dogrudan verilebilir. -observed ile flowmon'un gozlenen akis
// kumesindeki her BASARISIZ akis icin iki ucu cozulmus bir vaka (JSONL)
// yazilir; cozulemeyen akislar stderr'e gerekcesiyle dusulur.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/caner/k8s-agentic-sre/internal/collect"
	"github.com/caner/k8s-agentic-sre/internal/flow"
)

func main() {
	out := flag.String("o", "", "snapshot dizini (zorunlu)")
	observed := flag.String("observed", "", "flowmon -observed dosyasi: basarisiz akislar icin vaka uret")
	flag.Parse()
	if *out == "" {
		flag.Usage()
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := collect.Collect(ctx, collect.Kubectl)
	if err != nil {
		fail(err)
	}
	if err := s.WriteDir(*out); err != nil {
		fail(err)
	}
	fmt.Fprintf(os.Stderr, "snapshot %s: %d namespace, %d pod, %d NetworkPolicy",
		*out, len(s.Namespaces), len(s.Pods), s.PolicyCount())
	if n := len(s.Meta.Unmodeled); n > 0 {
		fmt.Fprintf(os.Stderr, ", np-guard'in GORMEDIGI %d politika: %v", n, s.Meta.Unmodeled)
	}
	fmt.Fprintln(os.Stderr)

	if *observed == "" {
		return
	}
	data, err := os.ReadFile(*observed)
	if err != nil {
		fail(err)
	}
	var set struct {
		Flows []flow.Flow `json:"flows"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		fail(fmt.Errorf("%s cozulemedi: %w", *observed, err))
	}
	enc := json.NewEncoder(os.Stdout)
	for _, f := range set.Flows {
		if f.Dropped == 0 && f.Refused == 0 {
			continue
		}
		c, err := s.BuildCase(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "atlandi %s -> %s:%d: %v\n", f.Src, f.Dst, f.Dport, err)
			continue
		}
		_ = enc.Encode(c)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "HATA:", err)
	os.Exit(1)
}
