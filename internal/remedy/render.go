package remedy

// render.go — dogrulanmis bir eylemi NetworkPolicy YAML'ina cevirir.
//
// YAML'in yapisi asagidaki sablonda SABIT. Modelin (ya da kural tabanli
// ureticinin) degistirebildigi tek sey bosluklara giren degerler, ve o
// degerler Validate()'ten gecmis olmak zorunda. Boylece:
//
//   - uretilen her manifest sozdizimi olarak gecerli
//   - her politika yalnizca Ingress, yalnizca TCP, yalnizca TEK port aciyor
//   - her politika agentic-sre tarafindan uretildigini etiketiyle belli ediyor
//     (geri alma ve denetim icin: "ajanin ekledigi kurallar hangileri?")
//
// Ad deterministik: ayni akis her zaman ayni adi uretir. Iki sonuc var --
// ayni oneri iki kez uygulanirsa ikinci uygulama yeni bir politika yaratmaz,
// ayni nesneyi gunceller (idempotent); ve senaryolar (senaryo, tohum, oneri
// hash'i) uclusuyle eslestirilebilir (§9).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"text/template"
)

// ManagedByLabel, ajanin olusturdugu her nesnede bulunur.
const ManagedByLabel = "app.kubernetes.io/managed-by"

const managedByValue = "agentic-sre"

var policyTmpl = template.Must(template.New("netpol").Parse(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{.Name}}
  namespace: {{.F.Namespace}}
  labels:
    {{.ManagedByKey}}: {{.ManagedByValue}}
  annotations:
    agentic-sre/flow: "{{.FlowText}}"
    agentic-sre/root-cause: {{.Cause}}
spec:
  podSelector:
    matchLabels:
{{- range $k, $v := .F.Target}}
      "{{$k}}": "{{$v}}"
{{- end}}
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
{{- range $k, $v := .F.Source}}
              "{{$k}}": "{{$v}}"
{{- end}}
{{- if .CrossNS}}
          # Ayni liste ogesinde: kaynak pod BU namespace'te OLMALI (VE).
          # and-or senaryosundaki hatanin tersine, burada VE kasitli.
          namespaceSelector:
            matchLabels:
              "kubernetes.io/metadata.name": "{{.F.SourceNamespace}}"
{{- end}}
      ports:
        - protocol: TCP
          port: {{.F.Port}}
`))

// Render, allow_flow eylemini NetworkPolicy YAML'ina cevirir. no_action icin
// uretilecek manifest yoktur; hata doner.
func Render(a Action) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	if a.Kind != KindAllowFlow {
		return nil, errors.New("yalnizca allow_flow manifest uretir")
	}
	f := a.Allow
	cross := f.SourceNamespace != "" && f.SourceNamespace != f.Namespace

	var buf bytes.Buffer
	err := policyTmpl.Execute(&buf, map[string]any{
		"Name":           PolicyName(f),
		"F":              f,
		"CrossNS":        cross,
		"FlowText":       flowText(f),
		"Cause":          a.RootCause,
		"ManagedByKey":   ManagedByLabel,
		"ManagedByValue": managedByValue,
	})
	if err != nil {
		return nil, fmt.Errorf("sablon calistirilamadi: %w", err)
	}
	return buf.Bytes(), nil
}

// PolicyName, akisin deterministik adi: "agentic-allow-" + 10 haneli hash.
//
// Etiket degerlerinden okunur bir ad kurmak cazip ama guvenli degil: etiket
// degerleri buyuk harf, alt cizgi, nokta icerebilir ve NetworkPolicy adinin
// kurallarina (kucuk harf DNS etiketi) uymayabilir. Okunur aciklama zaten
// agentic-sre/flow notunda duruyor.
func PolicyName(f *AllowFlow) string {
	// encoding/json map anahtarlarini sirali yazar, yani ayni akis her zaman
	// ayni baytlari -- ve ayni hash'i -- uretir.
	canon, _ := json.Marshal(struct {
		NS, SrcNS string
		T, S      map[string]string
		P         int
	}{f.Namespace, srcNS(f), f.Target, f.Source, f.Port})
	sum := sha256.Sum256(canon)
	return "agentic-allow-" + hex.EncodeToString(sum[:])[:10]
}

// flowText, insan icin okunur akis tarifi: "app=api -> app=store:19090".
func flowText(f *AllowFlow) string {
	return fmt.Sprintf("%s/%s -> %s/%s:%d",
		srcNS(f), labelText(f.Source), f.Namespace, labelText(f.Target), f.Port)
}

func srcNS(f *AllowFlow) string {
	if f.SourceNamespace == "" {
		return f.Namespace
	}
	return f.SourceNamespace
}

func labelText(m map[string]string) string {
	parts := make([]string, 0, len(m))
	for k, v := range m {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}
