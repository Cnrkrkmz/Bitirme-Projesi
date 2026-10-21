// remedy_test.go — eylem sozlesmesinin guvenlik ozelliklerini kilitler.
//
// Bu paket, ileride bir LLM'in ciktisini kumeye giden manifeste ceviren tek
// kapi. Buradaki testler "model ne uretirse uretsin" sorusunu cevapliyor:
// gecersiz, asiri genis ya da enjeksiyon iceren bir oneri YAML'a
// donusmemeli. Bir test kirmizi yanarsa sablon artik guvenli degil demektir.
package remedy

import (
	"strings"
	"testing"
)

// selectorFix, selector senaryosunun dogru onarimi: api -> store:19090.
const selectorFix = `{
  "action": "allow_flow",
  "root_cause": "selector_mismatch",
  "allow": {
    "namespace": "agentic-sre",
    "target": {"app": "store"},
    "source": {"app": "api"},
    "port": 19090
  }
}`

func TestDecodeRenderSelectorFix(t *testing.T) {
	a, err := Decode([]byte(selectorFix))
	if err != nil {
		t.Fatal(err)
	}
	y, err := Render(a)
	if err != nil {
		t.Fatal(err)
	}
	out := string(y)
	for _, want := range []string{
		"kind: NetworkPolicy",
		"namespace: agentic-sre",
		`"app": "store"`,
		`"app": "api"`,
		"port: 19090",
		"policyTypes: [Ingress]",
		"app.kubernetes.io/managed-by: agentic-sre",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ciktida %q yok:\n%s", want, out)
		}
	}
	// Ayni namespace: namespaceSelector OLMAMALI.
	if strings.Contains(out, "namespaceSelector") {
		t.Errorf("ayni namespace icin namespaceSelector uretildi:\n%s", out)
	}
}

func TestNameIsDeterministic(t *testing.T) {
	a, _ := Decode([]byte(selectorFix))
	b, _ := Decode([]byte(selectorFix))
	if PolicyName(a.Allow) != PolicyName(b.Allow) {
		t.Fatal("ayni akis farkli ad uretti")
	}
	b.Allow.Port = 19091
	if PolicyName(a.Allow) == PolicyName(b.Allow) {
		t.Fatal("farkli port ayni adi uretti")
	}
}

func TestCrossNamespaceUsesAnd(t *testing.T) {
	a, _ := Decode([]byte(selectorFix))
	a.Allow.SourceNamespace = "monitoring"
	y, err := Render(a)
	if err != nil {
		t.Fatal(err)
	}
	out := string(y)
	if !strings.Contains(out, `"kubernetes.io/metadata.name": "monitoring"`) {
		t.Fatalf("kaynak namespace secicisi yok:\n%s", out)
	}
	// namespaceSelector, podSelector ile AYNI liste ogesinde olmali (VE).
	// Ayri bir "- namespaceSelector" ogesi VEYA anlamina gelir ve monitoring
	// namespace'indeki HER pod'a kapi acardi.
	if strings.Contains(out, "- namespaceSelector") {
		t.Fatalf("namespaceSelector ayri ogede (VEYA) uretildi:\n%s", out)
	}
}

func TestNoAction(t *testing.T) {
	a, err := Decode([]byte(`{"action":"no_action","root_cause":"not_policy","reason":"hedefte dinleyen yok (refused)"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Render(a); err == nil {
		t.Fatal("no_action manifest uretmemeli")
	}
}

// Reddedilmesi gereken oneriler. Her biri bir LLM'in gercekten uretebilecegi
// bir hata turu.
func TestRejects(t *testing.T) {
	cases := map[string]string{
		"bilinmeyen eylem": `{"action":"delete_policy","root_cause":"selector_mismatch"}`,
		"bilinmeyen alan (egress uydurmasi)": `{"action":"allow_flow","root_cause":"selector_mismatch",
			"allow":{"namespace":"agentic-sre","target":{"app":"store"},"source":{"app":"api"},"port":19090,"egress":true}}`,
		"bos hedef = butun pod'lar": `{"action":"allow_flow","root_cause":"missing_rule",
			"allow":{"namespace":"agentic-sre","target":{},"source":{"app":"api"},"port":19090}}`,
		"bos kaynak = herkes": `{"action":"allow_flow","root_cause":"missing_rule",
			"allow":{"namespace":"agentic-sre","target":{"app":"store"},"source":{},"port":19090}}`,
		"YAML enjeksiyonu (etiket degeri)": `{"action":"allow_flow","root_cause":"selector_mismatch",
			"allow":{"namespace":"agentic-sre","target":{"app":"store\"\n  evil: \"x"},"source":{"app":"api"},"port":19090}}`,
		"YAML enjeksiyonu (anahtar)": `{"action":"allow_flow","root_cause":"selector_mismatch",
			"allow":{"namespace":"agentic-sre","target":{"app: x\n":"store"},"source":{"app":"api"},"port":19090}}`,
		"gecersiz namespace": `{"action":"allow_flow","root_cause":"selector_mismatch",
			"allow":{"namespace":"Agentic_SRE","target":{"app":"store"},"source":{"app":"api"},"port":19090}}`,
		"port 0": `{"action":"allow_flow","root_cause":"port_mismatch",
			"allow":{"namespace":"agentic-sre","target":{"app":"store"},"source":{"app":"api"},"port":0}}`,
		"port aralik disi": `{"action":"allow_flow","root_cause":"port_mismatch",
			"allow":{"namespace":"agentic-sre","target":{"app":"store"},"source":{"app":"api"},"port":70000}}`,
		"bilinmeyen kok neden": `{"action":"allow_flow","root_cause":"cosmic_rays",
			"allow":{"namespace":"agentic-sre","target":{"app":"store"},"source":{"app":"api"},"port":19090}}`,
		"tutarsiz: not_policy + allow_flow": `{"action":"allow_flow","root_cause":"not_policy",
			"allow":{"namespace":"agentic-sre","target":{"app":"store"},"source":{"app":"api"},"port":19090}}`,
		"no_action gerekcesiz":    `{"action":"no_action","root_cause":"not_policy"}`,
		"allow_flow parametresiz": `{"action":"allow_flow","root_cause":"missing_rule"}`,
	}
	for name, js := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode([]byte(js)); err == nil {
				t.Fatalf("kabul edildi, reddedilmeliydi:\n%s", js)
			}
		})
	}
}
