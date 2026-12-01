package agent

// apply.go — kapali dongunun 6. ve 7. adimlari (Proje Ozeti §3):
//
//	kapi KABUL  ->  onceki hali kaydet  ->  uygula  ->  eBPF ile dogrula
//	                                                     |-- akis geri geldi: bitti
//	                                                     `-- gelmedi: geri al
//
// # GERI ALMANIN ANLAMI
//
// Eylem kumesi yalnizca EKLEYEN eylemler iceriyor (allow_flow): mevcut hicbir
// politika degistirilmiyor. Bu yuzden geri almanin kapsami tek bir nesne:
// yamanin adini tasiyan politika. Uygulamadan once o adla bir nesne varsa
// aynen saklanir ve geri almada yeniden uygulanir; yoksa geri alma onu siler.
// Rapordaki snapshot semantigiyle ayni: kaydedileni geri yukle, kaydedilmemis
// olani sil.
//
// # NEDEN eBPF ILE DOGRULAMA
//
// Kapi np-guard'in MODELINE gore karar verdi; politikanin gercekten etkili
// olup olmadigini yalnizca dataplane soyler. np-guard'in gormedigi bir kural
// (ornegin Calico'nun kendi deny kurali) akisi hala kesiyorsa kapi yine de
// kabul eder -- tam olarak bu durumda geri alma devreye girer. "Uygulandi"
// basari degil; "akis yeniden kuruldu" basari.
//
// # UYGULAYICI
//
// Su an kubectl ile, ajanin kendi kimlik bilgileriyle uygulaniyor. Raporun
// mimarisinde kumeye yazan tek bilesen Operator olacak (RBAC ile sinirli);
// Applier'in arayuzu (Run) o gecis icin degismeden kalacak.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/caner/k8s-agentic-sre/internal/collect"
	"github.com/caner/k8s-agentic-sre/internal/remedy"
)

const npResource = "networkpolicies.networking.k8s.io"

// Applier, kabul edilmis bir yamayi kumeye uygular ve gerekirse geri alir.
type Applier struct {
	Run collect.Runner // kubectl; testlerde sahtesi
}

// Execution, uygulamanin izi. result.json'a yaziliyor.
type Execution struct {
	Namespace string `json:"namespace"`
	Policy    string `json:"policy"`
	// HadPrevious: ayni adla bir politika uygulamadan once vardi; geri alma
	// onu previous.json'dan geri yukler.
	HadPrevious  bool       `json:"had_previous"`
	AppliedAt    time.Time  `json:"applied_at"`
	Restored     bool       `json:"restored"`
	VerifiedAt   *time.Time `json:"verified_at,omitempty"`
	RolledBack   bool       `json:"rolled_back"`
	RolledBackAt *time.Time `json:"rolled_back_at,omitempty"`
	Error        string     `json:"error,omitempty"`
}

// Outcome, uygulamanin tek kelimelik sonucu.
func (e *Execution) Outcome() string {
	switch {
	case e == nil:
		return ""
	case e.Restored:
		return "restored"
	case e.RolledBack:
		return "rolled_back"
	default:
		return "failed"
	}
}

// Execute, r'deki kabul edilmis yamayi uygular. Yama dosyasi dir/patch.yaml
// olarak yazilmis olmali. waitRestored, akis eBPF'te yeniden kurulana kadar
// (true) ya da dogrulama penceresi dolana kadar (false) bekler. Sonuc
// r.Execution'a yazilir; donen hata yalnizca kumeye ulasilamadigi durumlar
// icin (geri alma da basarisizsa ikisi birden).
func (a Applier) Execute(ctx context.Context, r *Result, dir string, waitRestored func(context.Context) bool) error {
	if r.Decision != Apply || r.Proposal.Action.Kind != remedy.KindAllowFlow || r.Proposal.Action.Allow == nil {
		return errors.New("yalnizca kapinin kabul ettigi allow_flow uygulanir")
	}
	f := r.Proposal.Action.Allow
	ex := &Execution{Namespace: f.Namespace, Policy: remedy.PolicyName(f)}
	r.Execution = ex

	// 1. Onceki hal: ayni adla bir nesne var mi?
	prev, err := a.Run(ctx, "get", npResource, ex.Policy, "-n", ex.Namespace, "-o", "json")
	switch {
	case err == nil:
		ex.HadPrevious = true
		if err := os.WriteFile(filepath.Join(dir, "previous.json"), prev, 0o644); err != nil {
			return a.fail(ex, fmt.Errorf("onceki hal kaydedilemedi: %w", err))
		}
	case isNotFound(err):
	default:
		return a.fail(ex, fmt.Errorf("onceki hal okunamadi: %w", err))
	}

	// 2. Uygula.
	if _, err := a.Run(ctx, "apply", "-f", filepath.Join(dir, "patch.yaml")); err != nil {
		return a.fail(ex, fmt.Errorf("uygulanamadi: %w", err))
	}
	ex.AppliedAt = time.Now().UTC()

	// 3. Dogrula.
	if waitRestored(ctx) {
		t := time.Now().UTC()
		ex.Restored, ex.VerifiedAt = true, &t
		return nil
	}

	// 4. Geri al.
	if err := a.rollback(ctx, ex, prev, dir); err != nil {
		return a.fail(ex, fmt.Errorf("GERI ALINAMADI, elle mudahale gerekli: %w", err))
	}
	return nil
}

func (a Applier) rollback(ctx context.Context, ex *Execution, prev []byte, dir string) error {
	// Uygulamanin kendi suresi dolmus olabilir; geri alma ondan bagimsiz
	// calismali, yoksa en gerekli oldugu anda iptal edilir.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if !ex.HadPrevious {
		if _, err := a.Run(rctx, "delete", npResource, ex.Policy, "-n", ex.Namespace, "--ignore-not-found"); err != nil {
			return err
		}
	} else {
		clean, err := restorable(prev)
		if err != nil {
			return err
		}
		path := filepath.Join(dir, "restore.json")
		if err := os.WriteFile(path, clean, 0o644); err != nil {
			return err
		}
		if _, err := a.Run(rctx, "apply", "-f", path); err != nil {
			return err
		}
	}
	t := time.Now().UTC()
	ex.RolledBack, ex.RolledBackAt = true, &t
	return nil
}

func (a Applier) fail(ex *Execution, err error) error {
	ex.Error = err.Error()
	return err
}

// restorable, kubectl get ciktisindan sunucunun doldurdugu alanlari atar;
// kalan nesne yeniden uygulanabilir.
func restorable(obj []byte) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(obj, &m); err != nil {
		return nil, fmt.Errorf("onceki hal cozulemedi: %w", err)
	}
	delete(m, "status")
	if md, ok := m["metadata"].(map[string]any); ok {
		for _, k := range []string{"resourceVersion", "uid", "creationTimestamp", "generation", "managedFields", "selfLink"} {
			delete(md, k)
		}
		if an, ok := md["annotations"].(map[string]any); ok {
			delete(an, "kubectl.kubernetes.io/last-applied-configuration")
		}
	}
	return json.MarshalIndent(m, "", "  ")
}

func isNotFound(err error) bool {
	s := err.Error()
	return strings.Contains(s, "NotFound") || strings.Contains(s, "not found")
}
