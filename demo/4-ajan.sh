#!/usr/bin/env bash
# Senaryo 4 — KAPALI DONGU (kuru calistirma)
#
# Ilk uc demo eBPF'in arizayi GORDUGUNU gosteriyor. Bu demo ajanin o arizayla
# NE YAPTIGINI gosteriyor:
#
#   1. ajan baslar              flowmon (eBPF) | agent
#   2. bir politika bozulur     senaryo secilebilir
#   3. ajan kendiliginden       snapshot -> teshis -> yama -> kapi karari
#   4. yama API sunucusuna      --dry-run=server: gecerli mi, kabul ediliyor mu?
#   5. politika geri yuklenir
#
# Ajan kumeye HICBIR SEY uygulamaz; karari ve yamayi out/journal altina yazar.
#
#   ./demo/4-ajan.sh            # varsayilan: selector
#   ./demo/4-ajan.sh port
#   ./demo/4-ajan.sh and-or
source "$(dirname "$0")/lib.sh"

AGENT=$ROOT/bin/agent
JOURNAL=$ROOT/out/journal
WAIT_SECS=${WAIT_SECS:-60}   # ajanin karar vermesi icin en fazla bekleme

case ${1:-selector} in
	selector) FILE=31-break-selector.yaml POL=allow-store-data PORT=19090
		WHAT="app: api  ->  app: api-v2   (kural artik hicbir pod'a uymuyor)" ;;
	port)     FILE=32-break-port.yaml     POL=allow-api-admin  PORT=18081
		WHAT="port 18081  ->  18082   (dogru pod, yanlis port)" ;;
	and-or)   FILE=33-break-and-or.yaml   POL=allow-api-app    PORT=18080
		WHAT="namespaceSelector ile podSelector ayni ogede   (VEYA yerine VE)" ;;
	*) die "kullanim: $0 [selector|port|and-or]" ;;
esac

OUT=$(mktemp)
cleanup4() {
	cleanup
	rm -f "$OUT"
}
trap cleanup4 EXIT INT TERM

say "Hazirlik: dogru politikalar yukleniyor, ag kontrol ediliyor"
kubectl apply -f "$MAN/20-netpol-baseline.yaml" >/dev/null
sleep 5
preflight
[[ -x $AGENT ]] || die "$AGENT yok - once 'make build'"
command -v netpolicy >/dev/null || die "netpolicy yok - scripts/setup-deps.sh"

say "1/5  Ajan baslatiliyor: eBPF sensoru -> ajan (KURU CALISTIRMA)"
note "esik: ayni akis 2 kez basarisiz olunca vaka acilir"
sudo "$BIN" -dport "$PORT" -failed-only 2>/dev/null |
	"$AGENT" -journal "$JOURNAL" -cooldown 10m >"$OUT" 2>/dev/null &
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
grep -q 'gunluk :' "$OUT" || die "ajan $WAIT_SECS sn icinde karar vermedi"
sed 's/^/  /' "$OUT"
DIR=$(sed -n 's/^ *gunluk : //p' "$OUT" | tail -1)

if [[ -f $DIR/patch.yaml ]]; then
	say "4/5  Ajanin urettigi yama"
	sed 's/^/    /' "$DIR/patch.yaml"
	note "API sunucusu kabul ediyor mu? (--dry-run=server, kumeye yazilmaz)"
	kubectl apply --dry-run=server -f "$DIR/patch.yaml" | sed 's/^/    /'
else
	say "4/5  Yama yok: ajan mudahale etmemeye karar verdi"
fi
note "gunluk: $DIR  (snapshot/, result.json, patch.yaml)"

say "5/5  Politika geri yukleniyor"
kubectl apply -f "$MAN/20-netpol-baseline.yaml" >/dev/null
sudo pkill -INT -x flowmon 2>/dev/null
WATCHING=0
wait 2>/dev/null
say "Bitti."
