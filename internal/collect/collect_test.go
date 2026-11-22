// collect_test.go — snapshot ve IP cozumlemesini sahte bir kubectl ile
// sinar; kume gerekmez.
package collect

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caner/k8s-agentic-sre/internal/flow"
)

const podsJSON = `{"items":[
 {"metadata":{"name":"api","namespace":"agentic-sre","labels":{"app":"api"}},
  "spec":{"nodeName":"master"},"status":{"phase":"Running","podIP":"10.0.0.2","podIPs":[{"ip":"10.0.0.2"}]}},
 {"metadata":{"name":"store","namespace":"agentic-sre","labels":{"app":"store"}},
  "spec":{"nodeName":"master"},"status":{"phase":"Running","podIP":"10.0.0.3","podIPs":[{"ip":"10.0.0.3"}]}},
 {"metadata":{"name":"eski-is","namespace":"agentic-sre","labels":{"app":"job"}},
  "spec":{},"status":{"phase":"Succeeded","podIP":"10.0.0.3"}},
 {"metadata":{"name":"coredns-abc-x1","namespace":"kube-system","labels":{"k8s-app":"dns"},
  "ownerReferences":[{"kind":"ReplicaSet","name":"coredns-abc","controller":true}]},
  "spec":{},"status":{"phase":"Running","podIP":"10.0.1.1"}},
 {"metadata":{"name":"coredns-abc-x2","namespace":"kube-system","labels":{"k8s-app":"dns"},
  "ownerReferences":[{"kind":"ReplicaSet","name":"coredns-abc","controller":true}]},
  "spec":{},"status":{"phase":"Running","podIP":"10.0.1.2"}},
 {"metadata":{"name":"calico-node-q","namespace":"calico-system",
  "ownerReferences":[{"kind":"DaemonSet","name":"calico-node","controller":true}]},
  "spec":{"hostNetwork":true},"status":{"phase":"Running","podIP":"192.168.64.4"}}
]}`

const svcJSON = `{"items":[
 {"metadata":{"name":"store","namespace":"agentic-sre"},"spec":{"clusterIP":"10.96.0.10","selector":{"app":"store"}}},
 {"metadata":{"name":"kube-dns","namespace":"kube-system"},"spec":{"clusterIP":"10.96.0.53","selector":{"k8s-app":"dns"}}},
 {"metadata":{"name":"kubernetes","namespace":"default"},"spec":{"clusterIP":"10.96.0.1"}}
]}`

const calicoJSON = `{"items":[
 {"metadata":{"name":"knp.default.allow-x","namespace":"agentic-sre"}},
 {"metadata":{"name":"deny-store","namespace":"agentic-sre"}}
]}`

func fakeKubectl(ctx context.Context, args ...string) ([]byte, error) {
	switch strings.Join(args, " ") {
	case "get namespaces -o json":
		return []byte(`{"items":[{"metadata":{"name":"agentic-sre","labels":{"kubernetes.io/metadata.name":"agentic-sre"}}}]}`), nil
	case "get pods -o json -A":
		return []byte(podsJSON), nil
	case "get services -o json -A":
		return []byte(svcJSON), nil
	case "get networkpolicies.networking.k8s.io -o json -A":
		return []byte(`{"items":[{"metadata":{"name":"default-deny"}}]}`), nil
	case "get networkpolicies.projectcalico.org -A -o json":
		return []byte(calicoJSON), nil
	}
	return nil, errors.New(`error: the server doesn't have a resource type "x"`)
}

func snapshot(t *testing.T) *Snapshot {
	t.Helper()
	s, err := Collect(context.Background(), fakeKubectl)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestUnmodeled(t *testing.T) {
	got := snapshot(t).Meta.Unmodeled
	// knp.* Calico'nun networking.k8s.io yansimasi: sayilmamali.
	if len(got) != 1 || got[0] != "networkpolicies agentic-sre/deny-store" {
		t.Fatalf("beklenmeyen liste: %v", got)
	}
}

func TestResolve(t *testing.T) {
	s := snapshot(t)
	for ip, want := range map[string]string{
		"10.0.0.2":   "agentic-sre/api[Pod]",
		"10.0.0.3":   "agentic-sre/store[Pod]", // bitmis is ayni IP'yi tasiyor: sayilmamali
		"10.0.1.2":   "kube-system/coredns-abc[ReplicaSet]",
		"10.96.0.10": "agentic-sre/store[Pod]",              // ClusterIP -> tek pod
		"10.96.0.53": "kube-system/coredns-abc[ReplicaSet]", // iki replika, tek is yuku
	} {
		ep, err := s.Resolve(netip.MustParseAddr(ip))
		if err != nil {
			t.Errorf("%s: %v", ip, err)
			continue
		}
		if ep.Workload != want {
			t.Errorf("%s -> %s, beklenen %s", ip, ep.Workload, want)
		}
	}

	for ip, want := range map[string]error{
		"192.168.64.4": ErrHostNetwork,
		"8.8.8.8":      ErrNotInCluster,
	} {
		if _, err := s.Resolve(netip.MustParseAddr(ip)); !errors.Is(err, want) {
			t.Errorf("%s: %v, beklenen %v", ip, err, want)
		}
	}
	if _, err := s.Resolve(netip.MustParseAddr("10.96.0.1")); err == nil {
		t.Error("secicisiz Service cozulmemeli")
	}
}

func TestBuildCase(t *testing.T) {
	c, err := snapshot(t).BuildCase(flow.Flow{Key: flow.Key{
		Src: netip.MustParseAddr("10.0.0.2"), Dst: netip.MustParseAddr("10.0.0.3"), Dport: 19090,
	}, Dropped: 2})
	if err != nil {
		t.Fatal(err)
	}
	if c.Src.Labels["app"] != "api" || c.Dst.Labels["app"] != "store" || len(c.Unmodeled) != 1 {
		t.Fatalf("beklenmeyen vaka: %+v", c)
	}
}

func TestWriteReadDir(t *testing.T) {
	s := snapshot(t)
	dir := t.TempDir()
	if err := s.WriteDir(dir); err != nil {
		t.Fatal(err)
	}
	// np-guard dizindeki her .json/.yaml'i okur; meta dosyasi o uzantilarda olmamali.
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Name() == FileMeta {
			continue
		}
		if filepath.Ext(e.Name()) != ".json" {
			t.Errorf("beklenmeyen dosya: %s", e.Name())
		}
	}
	r, err := ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Pods) != len(s.Pods) || r.PolicyCount() != 1 || len(r.Meta.Unmodeled) != 1 {
		t.Fatalf("geri okunan snapshot farkli: %d pod, %d politika, %v",
			len(r.Pods), r.PolicyCount(), r.Meta.Unmodeled)
	}
}
