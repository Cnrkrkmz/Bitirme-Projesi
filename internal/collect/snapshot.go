// Package collect — kumenin o anki halini (pod'lar, namespace'ler,
// NetworkPolicy'ler) bir dizine doker ve gozlenen akislarin IP'lerini
// pod'lara cevirir.
//
// # NE ISE YARIYOR
//
// Kapali dongunun 2. adimi (Proje Ozeti §3): "Topla". Uretici ve karar kapisi
// kumeyle DOGRUDAN konusmaz; bu paketin yazdigi snapshot dizinini okur:
//
//	kubectl  ->  Collect()  ->  Snapshot  ->  WriteDir()  ->  dizin
//	                                                          |-> netpolicy (kapi)
//	                                                          `-> Resolve (vaka)
//
// # NEDEN DIZIN
//
// np-guard (netpolicy) canli kumeye karsi calismiyor: kumede uc ayri
// NetworkPolicy API turu var (networking.k8s.io, Calico, AdminNetworkPolicy)
// ve arac hangisini okuyacagini karistiriyor. Dizin modu ise sorunsuz. Ustelik
// dizin kapinin ihtiyac duydugu seyi de veriyor: "once" dizinini kopyalayip
// yamayi ekleyince "sonra" dizini hazir -- kumeye hicbir sey yazmadan.
//
// Ikinci kazanc tekrarlanabilirlik: ayni snapshot ayni karari uretir. Bir
// vaka sonradan (ya da Faz 4'te LLM ile) yeniden oynatilabilir.
//
// # NE DOKULUYOR, NE DOKULMUYOR
//
// Butun namespace'ler. Bir yama baska bir namespace'ten gelen trafigi de
// acabilir (namespaceSelector); kapinin bunu gorebilmesi icin kaynak
// olabilecek her pod'un dizinde olmasi gerekiyor. Bu kume boyutunda np-guard
// tum kumeyi ~60 ms'de analiz ediyor.
//
// Yalnizca networking.k8s.io/v1 NetworkPolicy'ler np-guard'a gidiyor. Calico
// ve AdminNetworkPolicy nesneleri np-guard'in modelinde YOK; bunlar sayilip
// Meta.Unmodeled'a yaziliyor. Kapi bu liste bos degilse kararina "analizorun
// gormedigi kurallar var" uyarisini ekliyor -- sessizce yok saymak, Proje
// Ozeti §3.4'un "analizor ile kume ayrisiyor" dedigi hatayi gizlerdi.
package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Runner, kubectl'i calistirir. Testlerde sahte bir Runner veriliyor.
type Runner func(ctx context.Context, args ...string) ([]byte, error)

// Kubectl, PATH'teki kubectl'i calistiran varsayilan Runner.
func Kubectl(ctx context.Context, args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "kubectl", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("kubectl %s: %w: %s", strings.Join(args, " "), err,
			strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// Dizindeki dosya adlari. np-guard dizindeki her .json/.yaml dosyasini
// Kubernetes nesnesi olarak okumaya calisir; meta bilgisi bu yuzden farkli
// uzantida (Kind alani olmayan bir JSON np-guard'in loguna hata dusurur).
const (
	FileNamespaces = "namespaces.json"
	FilePods       = "pods.json"
	FileServices   = "services.json"
	FilePolicies   = "networkpolicies.json"
	FileMeta       = "snapshot.meta"
)

// np-guard'in modellemedigi politika turleri. "Staged" turler uygulanmadigi
// icin listede yok: trafigi etkilemiyorlar.
var unmodeledResources = []string{
	"networkpolicies.projectcalico.org",
	"globalnetworkpolicies.projectcalico.org",
	"adminnetworkpolicies.policy.networking.k8s.io",
	"baselineadminnetworkpolicies.policy.networking.k8s.io",
}

// Meta, snapshot hakkinda np-guard'a gitmeyen bilgiler.
type Meta struct {
	CapturedAt time.Time `json:"captured_at"`
	// Unmodeled, np-guard'in gormedigi politikalar: "tur ns/ad" bicimde.
	Unmodeled []string `json:"unmodeled"`
}

// Snapshot, kumenin tek bir andaki hali.
//
// Ham kubectl ciktisi (raw) aynen saklaniyor: np-guard'a giden sey kumeden
// gelenin AYNISI olmali, bizim ayristirip yeniden yazdigimiz bir kopyasi
// degil. Pods/Services/Namespaces yalnizca IP cozumlemesi icin ayristiriliyor.
type Snapshot struct {
	Meta       Meta
	Namespaces []Namespace
	Pods       []Pod
	Services   []Service
	Policies   []NetworkPolicy // yalnizca networking.k8s.io/v1

	raw map[string][]byte // dosya adi -> kubectl JSON'u
}

// Namespace, namespaceSelector'larin baktigi etiketler icin.
type Namespace struct {
	Name   string
	Labels map[string]string
}

// Pod, IP -> kimlik eslesmesi icin gereken alanlar.
type Pod struct {
	Namespace   string
	Name        string
	Labels      map[string]string
	IPs         []string
	HostNetwork bool
	Node        string
	Phase       string
	// Owner, np-guard'in pod'u hangi is yuku adiyla raporladigi:
	// "ReplicaSet/coredns-589f44dc88". Sahibi yoksa bos.
	OwnerKind, OwnerName string
}

// Service, ClusterIP'ye giden bir baglantiyi pod'a cevirmek icin.
type Service struct {
	Namespace  string
	Name       string
	ClusterIPs []string
	Selector   map[string]string
}

// Collect, kumenin snapshot'ini alir. Butun namespace'ler okunuyor (bkz.
// paket aciklamasi). Calico/ANP turleri kumede kurulu degilse sessizce
// atlaniyor; kuruluysa sayiliyor.
func Collect(ctx context.Context, run Runner) (*Snapshot, error) {
	s := &Snapshot{raw: map[string][]byte{}}
	for file, res := range map[string]string{
		FileNamespaces: "namespaces",
		FilePods:       "pods",
		FileServices:   "services",
		FilePolicies:   "networkpolicies.networking.k8s.io",
	} {
		args := []string{"get", res, "-o", "json"}
		if res != "namespaces" {
			args = append(args, "-A")
		}
		out, err := run(ctx, args...)
		if err != nil {
			return nil, err
		}
		s.raw[file] = out
	}

	for _, res := range unmodeledResources {
		out, err := run(ctx, "get", res, "-A", "-o", "json")
		if err != nil {
			// Tur kumede tanimli degil: o turden kural da yok.
			if strings.Contains(err.Error(), "doesn't have a resource type") {
				continue
			}
			return nil, err
		}
		names, err := unmodeledNames(res, out)
		if err != nil {
			return nil, err
		}
		s.Meta.Unmodeled = append(s.Meta.Unmodeled, names...)
	}
	sort.Strings(s.Meta.Unmodeled)
	s.Meta.CapturedAt = time.Now().UTC()

	if err := s.parse(); err != nil {
		return nil, err
	}
	return s, nil
}

// unmodeledNames, bir Calico/ANP listesindeki nesnelerin adlarini dondurur.
//
// Calico'nun v3 API'si networking.k8s.io politikalarini da "knp.default.<ad>"
// adiyla yansitabiliyor; onlar zaten np-guard'a gidiyor, sayilmamali.
func unmodeledNames(res string, data []byte) ([]string, error) {
	var l kList[struct {
		Metadata objectMeta `json:"metadata"`
	}]
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("%s cozulemedi: %w", res, err)
	}
	kind, _, _ := strings.Cut(res, ".")
	var out []string
	for _, it := range l.Items {
		n := it.Metadata.Name
		if strings.HasPrefix(n, "knp.") || strings.HasPrefix(n, "kanp.") || strings.HasPrefix(n, "kbanp.") {
			continue
		}
		if it.Metadata.Namespace != "" {
			n = it.Metadata.Namespace + "/" + n
		}
		out = append(out, kind+" "+n)
	}
	return out, nil
}

// WriteDir, snapshot'i np-guard'in okuyabilecegi bir dizine yazar. Dizin
// yoksa olusturulur; varsa icindeki ayni adli dosyalarin uzerine yazilir.
func (s *Snapshot) WriteDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for file, data := range s.raw {
		if err := os.WriteFile(filepath.Join(dir, file), data, 0o644); err != nil {
			return err
		}
	}
	meta, err := json.MarshalIndent(s.Meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, FileMeta), append(meta, '\n'), 0o644)
}

// ReadDir, WriteDir'in yazdigi dizini geri okur. Kapi ve uretici kumeye
// gitmeden, kaydedilmis bir snapshot uzerinde calisabilsin diye.
func ReadDir(dir string) (*Snapshot, error) {
	s := &Snapshot{raw: map[string][]byte{}}
	for _, file := range []string{FileNamespaces, FilePods, FileServices, FilePolicies} {
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			return nil, err
		}
		s.raw[file] = data
	}
	meta, err := os.ReadFile(filepath.Join(dir, FileMeta))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(meta) > 0 {
		if err := json.Unmarshal(meta, &s.Meta); err != nil {
			return nil, fmt.Errorf("%s cozulemedi: %w", FileMeta, err)
		}
	}
	return s, s.parse()
}

// PolicyCount, snapshot'taki networking.k8s.io politikalarinin sayisi.
func (s *Snapshot) PolicyCount() int { return len(s.Policies) }

// --- kubectl JSON'unun bize gereken kismi ---

type kList[T any] struct {
	Items []T `json:"items"`
}

type objectMeta struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace"`
	ResourceVersion string            `json:"resourceVersion"`
	Labels          map[string]string `json:"labels"`
	OwnerReferences []struct {
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		Controller bool   `json:"controller"`
	} `json:"ownerReferences"`
}

func (s *Snapshot) parse() error {
	var ns kList[struct {
		Metadata objectMeta `json:"metadata"`
	}]
	if err := json.Unmarshal(s.raw[FileNamespaces], &ns); err != nil {
		return fmt.Errorf("%s cozulemedi: %w", FileNamespaces, err)
	}
	s.Namespaces = s.Namespaces[:0]
	for _, it := range ns.Items {
		s.Namespaces = append(s.Namespaces, Namespace{it.Metadata.Name, it.Metadata.Labels})
	}

	var pods kList[struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			HostNetwork bool   `json:"hostNetwork"`
			NodeName    string `json:"nodeName"`
		} `json:"spec"`
		Status struct {
			Phase  string `json:"phase"`
			PodIP  string `json:"podIP"`
			PodIPs []struct {
				IP string `json:"ip"`
			} `json:"podIPs"`
		} `json:"status"`
	}]
	if err := json.Unmarshal(s.raw[FilePods], &pods); err != nil {
		return fmt.Errorf("%s cozulemedi: %w", FilePods, err)
	}
	s.Pods = s.Pods[:0]
	for _, it := range pods.Items {
		p := Pod{
			Namespace:   it.Metadata.Namespace,
			Name:        it.Metadata.Name,
			Labels:      it.Metadata.Labels,
			HostNetwork: it.Spec.HostNetwork,
			Node:        it.Spec.NodeName,
			Phase:       it.Status.Phase,
		}
		for _, ip := range it.Status.PodIPs {
			p.IPs = append(p.IPs, ip.IP)
		}
		if len(p.IPs) == 0 && it.Status.PodIP != "" {
			p.IPs = []string{it.Status.PodIP}
		}
		for _, o := range it.Metadata.OwnerReferences {
			if o.Controller {
				p.OwnerKind, p.OwnerName = o.Kind, o.Name
				break
			}
		}
		s.Pods = append(s.Pods, p)
	}

	var svcs kList[struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			ClusterIP  string            `json:"clusterIP"`
			ClusterIPs []string          `json:"clusterIPs"`
			Selector   map[string]string `json:"selector"`
		} `json:"spec"`
	}]
	if err := json.Unmarshal(s.raw[FileServices], &svcs); err != nil {
		return fmt.Errorf("%s cozulemedi: %w", FileServices, err)
	}
	s.Services = s.Services[:0]
	for _, it := range svcs.Items {
		ips := it.Spec.ClusterIPs
		if len(ips) == 0 && it.Spec.ClusterIP != "" {
			ips = []string{it.Spec.ClusterIP}
		}
		s.Services = append(s.Services, Service{
			Namespace: it.Metadata.Namespace, Name: it.Metadata.Name,
			ClusterIPs: ips, Selector: it.Spec.Selector,
		})
	}

	pol, err := parsePolicies(s.raw[FilePolicies])
	if err != nil {
		return fmt.Errorf("%s cozulemedi: %w", FilePolicies, err)
	}
	s.Policies = pol
	return nil
}
