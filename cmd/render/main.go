// Command render — eylem JSON'unu stdin'den okur, NetworkPolicy YAML'ini
// stdout'a yazar.
//
//	echo '{"action":"allow_flow", ...}' | ./bin/render > policy.yaml
//
// Kapali dongunun 3. adiminin (Uret) komut satiri ucu. Faz 2'de kural tabanli
// uretici, Faz 4'te LLM ayni JSON'u uretecek; ikisinin ciktisi da bu aractan
// gecip ayni sablona giriyor. Gecersiz bir eylem burada durur: hata kodu
// 1 ile cikilir ve hicbir YAML uretilmez.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/caner/k8s-agentic-sre/internal/remedy"
)

func main() {
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "render: stdin okunamadi: %v\n", err)
		os.Exit(1)
	}
	a, err := remedy.Decode(in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "render: eylem reddedildi: %v\n", err)
		os.Exit(1)
	}
	if a.Kind == remedy.KindNoAction {
		fmt.Fprintf(os.Stderr, "render: no_action (%s) -- uretilecek manifest yok\n", a.Reason)
		return
	}
	y, err := remedy.Render(a)
	if err != nil {
		fmt.Fprintf(os.Stderr, "render: %v\n", err)
		os.Exit(1)
	}
	os.Stdout.Write(y)
}
