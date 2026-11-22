// Command gate — onerilen bir NetworkPolicy yamasini snapshot dizinine karsi
// sinar ve karari JSON olarak yazar. Kumeye hicbir sey yazmaz.
//
//	./bin/gate -before out/snap -patch policy.yaml \
//	    -src agentic-sre/api -dst agentic-sre/store -port 19090
//
// -src/-dst pod adi ("ns/ad"); np-guard'in is yuku adina snapshot'tan
// cevriliyor. -before bir collect snapshot'i degilse (ornegin repodaki
// manifestlerden kurulmus bir dizin) -src/-dst dogrudan np-guard adi
// olarak verilebilir: "agentic-sre/api[Pod]".
//
// Cikis kodu: 0 kabul, 3 red, 1 hata. Boylece betiklerde
// `gate ... && kubectl apply -f policy.yaml` yazilabilir.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/caner/k8s-agentic-sre/internal/collect"
	"github.com/caner/k8s-agentic-sre/internal/gate"
)

func main() {
	before := flag.String("before", "", "snapshot dizini (zorunlu)")
	patch := flag.String("patch", "-", "yama YAML'i; - = stdin")
	src := flag.String("src", "", "kaynak pod (ns/ad) ya da np-guard adi")
	dst := flag.String("dst", "", "hedef pod (ns/ad) ya da np-guard adi")
	port := flag.Int("port", 0, "hedef TCP portu")
	np := flag.String("netpolicy", "", "netpolicy ikilisi (bos = PATH)")
	flag.Parse()
	if *before == "" || *src == "" || *dst == "" || *port == 0 {
		flag.Usage()
		os.Exit(2)
	}

	var y []byte
	var err error
	if *patch == "-" {
		y, err = io.ReadAll(os.Stdin)
	} else {
		y, err = os.ReadFile(*patch)
	}
	if err != nil {
		fail(err)
	}

	var unmodeled []string
	snap, snapErr := collect.ReadDir(*before)
	if snapErr == nil {
		unmodeled = snap.Meta.Unmodeled
	} else {
		snap = nil // snapshot degil: adlar np-guard adi kabul edilir
	}
	want := gate.Want{
		Src: workload(snap, *src), Dst: workload(snap, *dst),
		Proto: gate.TCP, Port: *port,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	v, err := gate.Analyzer{Bin: *np}.Evaluate(ctx, *before, y, want, unmodeled)
	if err != nil {
		fail(err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	if !v.Accept {
		os.Exit(3)
	}
}

// workload, "ns/ad"i np-guard adina cevirir. Zaten "[Tur]" tasiyorsa ya da
// snapshot yoksa oldugu gibi birakir.
func workload(s *collect.Snapshot, name string) string {
	if strings.HasSuffix(name, "]") {
		return name
	}
	if s != nil {
		if p, ok := s.Pod(name); ok {
			return p.WorkloadID()
		}
		fail(fmt.Errorf("pod snapshot'ta yok: %s", name))
	}
	return name + "[Pod]"
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "HATA:", err)
	os.Exit(1)
}
