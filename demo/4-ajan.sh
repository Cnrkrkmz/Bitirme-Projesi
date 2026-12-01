#!/usr/bin/env bash
# Senaryo 4 — KAPALI DONGU
#
# Ilk uc demo eBPF'in arizayi GORDUGUNU gosteriyor. Bu demo ajanin o arizayla
# NE YAPTIGINI gosteriyor:
#
#   1. ajan baslar              flowmon (eBPF) | agent
#   2. bir politika bozulur     senaryo secilebilir
#   3. ajan kendiliginden       snapshot -> teshis -> yama -> kapi karari
#                               (APPLY=1: -> uygula -> eBPF ile dogrula -> gerekirse geri al)
#   4. sonuc                    kuru: yama + API sunucusunun --dry-run cevabi
#                               APPLY=1: bozuk politika hala yerinde, trafik yine de akiyor
#   5. temizlik                 ajanin politikasi silinir, baseline geri yuklenir
#
#   ./demo/4-ajan.sh               # kuru calistirma, selector
#   ./demo/4-ajan.sh port
#   APPLY=1 ./demo/4-ajan.sh       # kapali dongu: ajan yamayi kendisi uygular
source "$(dirname "$0")/lib.sh"

AGENT=$ROOT/bin/agent
JOURNAL=$ROOT/out/journal
APPLY=${APPLY:-0}
VERIFY=${VERIFY:-20s}   # uygulamadan sonra akisin geri gelmesi icin beklenecek sure
if [[ $APPLY == 1 ]]; then WAIT_DEFAULT=90; else WAIT_DEFAULT=60; fi
WAIT_SECS=${WAIT_SECS:-$WAIT_DEFAULT}   # ajanin isini bitirmesi icin en fazla bekleme

case ${1:-selector} in
	selector) FILE=31-break-selector.yaml POL=allow-store-data PORT=19090 SRC=api DST=store
		WHAT="app: api  ->  app: api-v2   (kural artik hicbir pod'a uymuyor)" ;;
	port)     FILE=32-break-port.yaml     POL=allow-api-admin  PORT=18081 SRC=frontend DST=api
		WHAT="port 18081  ->  18082   (dogru pod, yanlis port)" ;;
	and-or)   FILE=33-break-and-or.yaml   POL=allow-api-app    PORT=18080 SRC=frontend DST=api
		WHAT="namespaceSelector ile podSelector ayni ogede   (VEYA yerine VE)" ;;
	*) die "kullanim: [APPLY=1] $0 [selector|port|and-or]" ;;
esac

OUT=$(mktemp)
cleanup4() {
	cleanup
	rm -f "$OUT"
}
trap cleanup4 EXIT INT TERM

say "Hazirlik: dogru politikalar yukleniyor, ag kontrol ediliyor"
kubectl delete networkpolicy -n "$NS" -l app.kubernetes.io/managed-by=agentic-sre --ignore-not-found >/dev/null
kubectl apply -f "$MAN/20-netpol-baseline.yaml" >/dev/null
sleep 5
preflight
[[ -x $AGENT ]] || die "$AGENT yok - once 'make build'"
command -v netpolicy >/dev/null || die "netpolicy yok - scripts/setup-deps.sh"

if [[ $APPLY == 1 ]]; then
	say "1/5  Ajan baslatiliyor: eBPF sensoru -> ajan (KAPALI DONGU: uygular, dogrular, gerekirse geri alir)"
	note "esik: ayni akis 2 kez basarisiz olunca vaka acilir; dogrulama penceresi: $VERIFY"
	# -failed-only YOK: dogrulama akisin yeniden "established" oldugunu gormeye dayaniyor.
	sudo "$BIN" -dport "$PORT" 2>/dev/null |
		"$AGENT" -apply -verify-window "$VERIFY" -journal "$JOURNAL" -cooldown 10m >"$OUT" 2>/dev/null &
else
	say "1/5  Ajan baslatiliyor: eBPF sensoru -> ajan (KURU CALISTIRMA)"
	note "esik: ayni akis 2 kez basarisiz olunca vaka acilir"
	sudo "$BIN" -dport "$PORT" -failed-only 2>/dev/null |
		"$AGENT" -journal "$JOURNAL" -cooldown 10m >"$OUT" 2>/dev/null &
fi
WATCHING=1
sleep 3

say "2/5  Ariza: '$POL' politikasi bozuluyor"
note "$WHAT"
kubectl apply -f "$MAN/$FILE" >/dev/null

say "3/5  Ajan calisiyor -- kimse bir sey yapmiyor"
for ((i = 0; i < WAIT_SECS; i++)); do
	grep -q 'gunluk :' "$OUT" && break
	printf '.'
	sleep 1
done
echo
grep -q 'gunluk :' "$OUT" || die "ajan $WAIT_SECS sn icinde isini bitirmedi"
sed 's/^/  /' "$OUT"
DIR=$(sed -n 's/^ *gunluk : //p' "$OUT" | tail -1)

if [[ $APPLY == 1 ]]; then
	say "4/5  Kumede simdi ne var?"
	kubectl get networkpolicy -n "$NS" --no-headers -o custom-columns=NAME:.metadata.name |
		while read -r p; do
			if [[ $p == agentic-* ]]; then note "$p   <- ajanin ekledigi"
			elif [[ $p == "$POL" ]]; then note "$p   <- hala bozuk, ajan dokunmadi"
			else note "$p"; fi
		done
	note "$SRC -> $DST:$PORT su an calisiyor mu? (pod icinden gercek istek)"
	if kubectl exec -n "$NS" "$SRC" -- wget -T 3 -qO /dev/null "http://$DST.$NS.svc.cluster.local:$PORT/" 2>/dev/null; then
		printf '    %sEVET%s: trafik geri geldi, politika hala bozukken\n' "$B" "$N"
	else
		printf '    %sHAYIR%s: trafik gelmiyor (ajan yamayi geri aldiysa beklenen sonuc)\n' "$R" "$N"
	fi
elif [[ -f $DIR/patch.yaml ]]; then
	say "4/5  Ajanin urettigi yama"
	sed 's/^/    /' "$DIR/patch.yaml"
	note "API sunucusu kabul ediyor mu? (--dry-run=server, kumeye yazilmaz)"
	kubectl apply --dry-run=server -f "$DIR/patch.yaml" | sed 's/^/    /'
else
	say "4/5  Yama yok: ajan mudahale etmemeye karar verdi"
fi
note "gunluk: $DIR  (snapshot/, result.json, patch.yaml)"

say "5/5  Temizlik: ajanin politikasi siliniyor, baseline geri yukleniyor"
kubectl delete networkpolicy -n "$NS" -l app.kubernetes.io/managed-by=agentic-sre --ignore-not-found >/dev/null
kubectl apply -f "$MAN/20-netpol-baseline.yaml" >/dev/null
sudo pkill -INT -x flowmon 2>/dev/null
WATCHING=0
wait 2>/dev/null
say "Bitti."
