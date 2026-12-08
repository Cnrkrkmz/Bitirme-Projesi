// Package remedy — ureticinin onerdigi eylemi tanimlar, dogrular ve
// Kubernetes manifestine cevirir.
//
// # NE ISE YARIYOR
//
// Kapali dongunun 3. adimi (Proje Ozeti §3): "Uret". Uretici -- Faz 2'de kural
// tabanli kod, Faz 4'te LLM -- YAML YAZMAZ. Bu paketteki Action yapisina uyan
// bir JSON doldurur; YAML'i Render() sablondan uretir.
//
//	uretici  ->  Action (JSON)  ->  Validate()  ->  Render()  ->  NetworkPolicy YAML
//
// NEDEN BOYLE (§3.1 "The action space is closed")
//
// Serbest YAML ya da kubectl komutu ureten bir model sozdizimi hatasi yapabilir,
// gereginden genis kural yazabilir, hatta istenmeyen bir alan ekleyebilir.
// Kapali eylem kumesi bunlarin hepsini yapisal olarak imkansiz kiliyor:
//
//   - Model yalnizca bu dosyadaki eylemlerden birini SECEBILIR.
//   - Parametreler Validate()'ten gecmek zorunda; Kubernetes adlandirma
//     kurallarina uymayan bir deger (ornegin YAML enjekte etmeye calisan bir
//     etiket) reddedilir.
//   - YAML'in yapisi sablonda sabit; model yalnizca bosluklari dolduruyor.
//
// EYLEM KUMESI (v0)
//
//	allow_flow  tek bir akisi (kaynak -> hedef:port) acan YENI bir politika ekle
//	no_action   mudahale etme; sebebini yaz
//
// allow_flow mevcut politikalara DOKUNMAZ, yalnizca ekler. Sebep: proje
// reaktif (§9) -- kirik olani onarir, var olani yeniden yazmaz. Mevcut bir
// kurali duzenlemek, o kuralin gozlem penceresinde gorulmeyen mesru akislara
// (gece 03:00'teki is) da izin veriyor olabilecegi icin UPR riski tasir; yeni
// ve dar bir kural eklemek tasimaz.
//
// Bedeli: bozuk kural yerinde kalir. port senaryosunda yanlislikla acilan
// 18082 acik kalmaya devam eder -- onu kapatmak "mevcut kurali duzelt" eylemi
// gerektirir ve sonraki surume birakildi.
//
// no_action ayri bir eylem cunku "dogru sekilde mudahale etmemek" ayri bir
// basari kategorisi (§3.1): uygulama coktuyse (refused) ya da sorun ag
// politikasinda degilse, politika eklemek yanlis cevaptir.
package remedy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Kind, kapali eylem kumesinin elemanlari.
type Kind string

const (
	KindAllowFlow Kind = "allow_flow"
	KindNoAction  Kind = "no_action"
)

// RootCause, ureticinin koydugu teshis. Eylemden AYRI tutuluyor: farkli kok
// nedenler ayni eylemle onarilabilir (uc senaryomuzun ucu de allow_flow ile
// onariliyor), ama teshis dogrulugu ayrica olculuyor (§8, "Diagnosis" --
// senaryolarin dogru cevabi bilindigi icin bir siniflandirma problemi).
type RootCause string

const (
	CauseSelectorMismatch RootCause = "selector_mismatch" // kural yanlis pod'u ariyor
	CausePortMismatch     RootCause = "port_mismatch"     // dogru pod, yanlis port
	CauseAndOrConfusion   RootCause = "and_or_confusion"  // iki secici ayni ogede: VE
	CauseProtocolMismatch RootCause = "protocol_mismatch" // dogru pod ve port, yanlis protokol
	CauseWrongTarget      RootCause = "wrong_target"      // kural dogru, ama yanlis pod'u koruyor
	CauseMissingRule      RootCause = "missing_rule"      // akisa izin veren kural hic yok
	CauseNotPolicy        RootCause = "not_policy"        // sorun ag politikasinda degil
)

var knownCauses = map[RootCause]bool{
	CauseSelectorMismatch: true, CausePortMismatch: true, CauseAndOrConfusion: true,
	CauseProtocolMismatch: true, CauseWrongTarget: true,
	CauseMissingRule: true, CauseNotPolicy: true,
}

// Known, kok neden tanimli kumede mi (ornegin senaryo cevap anahtarindaki
// bir yazim hatasini yakalamak icin).
func (c RootCause) Known() bool { return knownCauses[c] }

// Action, ureticinin tek ciktisi.
type Action struct {
	Kind      Kind       `json:"action"`
	RootCause RootCause  `json:"root_cause"`
	Allow     *AllowFlow `json:"allow,omitempty"`  // Kind == allow_flow ise dolu
	Reason    string     `json:"reason,omitempty"` // Kind == no_action ise dolu
}

// AllowFlow, acilacak tek akis.
//
// Kaynak ve hedef IP ile degil ETIKETLE tanimlaniyor: NetworkPolicy etiketle
// calisir, pod IP'leri ise her yeniden baslatmada degisir.
type AllowFlow struct {
	Namespace       string            `json:"namespace"`                  // hedef pod'un namespace'i
	Target          map[string]string `json:"target"`                     // hedef pod'un etiketleri
	Source          map[string]string `json:"source"`                     // kaynak pod'un etiketleri
	SourceNamespace string            `json:"source_namespace,omitempty"` // bos = hedefle ayni
	Port            int               `json:"port"`
}

// Decode, JSON'u Action'a cevirir ve dogrular.
//
// Bilinmeyen alanlar REDDEDILIYOR: model sablonda olmayan bir alan uydurursa
// (ornegin "egress" ya da "allow_all") sessizce yok sayilmak yerine hata
// donuyor. Sessizce yok saymak, modelin niyetinin uygulanmadigini gizlerdi.
func Decode(data []byte) (Action, error) {
	var a Action
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return Action{}, fmt.Errorf("eylem JSON'u cozulemedi: %w", err)
	}
	return a, a.Validate()
}

// Kubernetes adlandirma kurallari (apimachinery/pkg/util/validation ile ayni).
var (
	reDNSLabel  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	reLabelName = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)
	reDNSSubdom = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// Validate, eylemin sablona girmeden once guvenli ve anlamli oldugunu
// dogrular. Buradan gecemeyen bir eylem hicbir zaman YAML'a donusmez.
func (a Action) Validate() error {
	if !knownCauses[a.RootCause] {
		return fmt.Errorf("bilinmeyen kok neden: %q", a.RootCause)
	}
	switch a.Kind {
	case KindNoAction:
		if a.Allow != nil {
			return errors.New("no_action eylemi 'allow' tasiyamaz")
		}
		if strings.TrimSpace(a.Reason) == "" {
			return errors.New("no_action icin 'reason' zorunlu")
		}
		return nil
	case KindAllowFlow:
		if a.Allow == nil {
			return errors.New("allow_flow icin 'allow' zorunlu")
		}
		if a.RootCause == CauseNotPolicy {
			// Sorun politikada degilse politika eklemek tutarsiz bir oneri.
			return errors.New("kok neden not_policy iken allow_flow onerilemez")
		}
		return a.Allow.validate()
	default:
		return fmt.Errorf("bilinmeyen eylem: %q (izin verilenler: allow_flow, no_action)", a.Kind)
	}
}

func (f *AllowFlow) validate() error {
	if err := checkNamespace("namespace", f.Namespace); err != nil {
		return err
	}
	if f.SourceNamespace != "" {
		if err := checkNamespace("source_namespace", f.SourceNamespace); err != nil {
			return err
		}
	}
	// Bos etiket kumesi = "o namespace'teki BUTUN pod'lar". Hedefte bos
	// birakmak kurali herkese, kaynakta bos birakmak herkesten gelene uygular
	// -- ikisi de istenen tek akistan cok daha genis bir kapi acar ve PMR'yi
	// patlatir. Bu yuzden ikisi de en az bir etiket istiyor.
	if err := checkLabels("target", f.Target); err != nil {
		return err
	}
	if err := checkLabels("source", f.Source); err != nil {
		return err
	}
	if f.Port < 1 || f.Port > 65535 {
		return fmt.Errorf("gecersiz port: %d", f.Port)
	}
	return nil
}

func checkNamespace(field, ns string) error {
	if len(ns) == 0 || len(ns) > 63 || !reDNSLabel.MatchString(ns) {
		return fmt.Errorf("%s gecerli bir Kubernetes adi degil: %q", field, ns)
	}
	return nil
}

func checkLabels(field string, m map[string]string) error {
	if len(m) == 0 {
		return fmt.Errorf("%s en az bir etiket icermeli (bos secici butun pod'lari kapsar)", field)
	}
	for k, v := range m {
		if !validLabelKey(k) {
			return fmt.Errorf("%s: gecersiz etiket anahtari %q", field, k)
		}
		// Etiket degeri bos olabilir (Kubernetes izin veriyor), ama doluysa
		// kurala uymali. Bu kontrol ayni zamanda YAML enjeksiyonunu da
		// engelliyor: tirnak, iki nokta, satir sonu bu kumede yok.
		if len(v) > 63 || (v != "" && !reLabelName.MatchString(v)) {
			return fmt.Errorf("%s: %q anahtari icin gecersiz deger %q", field, k, v)
		}
	}
	return nil
}

// validLabelKey: [onek/]ad. Onek bir DNS alt alan adi (<= 253), ad <= 63.
func validLabelKey(k string) bool {
	prefix, name, hasPrefix := strings.Cut(k, "/")
	if !hasPrefix {
		name, prefix = prefix, ""
	}
	if hasPrefix && (len(prefix) == 0 || len(prefix) > 253 || !reDNSSubdom.MatchString(prefix)) {
		return false
	}
	return len(name) > 0 && len(name) <= 63 && reLabelName.MatchString(name)
}
