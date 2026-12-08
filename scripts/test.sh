#!/usr/bin/env bash
# Birim testlerini ve ajanin senaryo testlerini tek komutla calistirir.
#
#   ./scripts/test.sh                   butun birim testleri + ozet
#   ./scripts/test.sh senaryolar        bes ariza senaryosu: ajanin karari, teshisi,
#                                       kanitlari ve kapi karari (yamalar gizli)
#   ./scripts/test.sh senaryolar yama   ayni, urettigi yamalarla (YAML) birlikte
#   ./scripts/test.sh port              tek senaryo, yamasiyla:
#                                       selector|port|and-or|protocol|target
#   ./scripts/test.sh metrikler         ajanin bes senaryodaki gercek sonuclarini
#                                       cevap anahtariyla olcer (teshis, UPR, PMR)
#
# Kume, root ya da eBPF gerekmez. Ajan ve kapi testleri gercek np-guard'i
# (netpolicy) calistirir; PATH'te yoksa bu testler ATLANIR -- betik uyarir.
# internal/probe derlenmis eBPF nesnesini (make bpf, clang) gomdugu icin o
# dosya yoksa paket listeden cikarilir.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
export PATH="$PATH:/usr/local/go/bin:/snap/bin:$HOME/go/bin"

SCENARIOS=(selector port and-or protocol target)

if [[ -t 1 ]]; then
	G=$'\e[32m' R=$'\e[31m' Y=$'\e[33m' B=$'\e[1m' D=$'\e[2m' N=$'\e[0m'
else
	G='' R='' Y='' B='' D='' N=''
fi
die() { echo "${R}HATA:${N} $*" >&2; exit 1; }

command -v go >/dev/null || die "go bulunamadi (sudo snap install go --classic)"
export PATH="$PATH:$(go env GOPATH)/bin"
if ! command -v netpolicy >/dev/null; then
	echo "${Y}UYARI:${N} netpolicy (np-guard) yok: ajan ve kapi testleri ATLANACAK."
	echo "       Kurmak icin: go install github.com/np-guard/netpol-analyzer/cmd/netpolicy@v1.4.4"
	echo
fi

# Renkli ve sade cikti: "agent_test.go:163: " onekini at, sonuclari boya.
pretty() {
	sed -E -e 's/^( +)[a-z_]+_test\.go:[0-9]+: /\1/' \
		-e "s/^(\s*--- PASS.*)/${G}\1${N}/" \
		-e "s/^(\s*--- FAIL.*)/${R}\1${N}/" \
		-e "s/^(\s*--- SKIP.*)/${Y}\1${N}/" \
		-e "s/^(=== RUN +TestScenarios\/.*)/\n${B}\1${N}/" \
		-e "s/^( +)(teshis : .*)/\1${B}\2${N}/"
}

# Yamanin YAML satirlari 8 bosluk girintili; YAMA=0 iken atlaniyor.
YAMA=1
shorten() {
	if [[ $YAMA == 0 ]]; then
		awk '/yama   :/ { print "    yama   : (gizli -- gostermek icin: senaryolar yama)"; skip=1; next }
		     skip && /^        / { next }
		     { skip=0; print }'
	else
		cat
	fi
}

scenarios() {
	local sel=${1:-}
	echo "${B}Ajanin senaryo testleri${N} ${D}(kural tabanli uretici + sablon + gercek np-guard kapisi)${N}"
	go test ./internal/agent -run "TestScenarios${sel:+/^$sel\$}" -v -count=1 2>&1 | shorten | pretty
	return "${PIPESTATUS[0]}"
}

all_tests() {
	local pkgs=() p
	for p in internal/*/; do
		p=${p%/}
		if [[ $p == internal/probe && ! -f internal/probe/bpf/flowmon.bpf.o ]]; then
			echo "${D}not: internal/probe atlandi -- derlenmis eBPF nesnesi yok (make bpf, clang gerekir)${N}"
			continue
		fi
		pkgs+=("./$p")
	done
	echo "${B}Birim testleri${N} ${D}(${#pkgs[@]} paket)${N}"
	local out rc
	out=$(mktemp)
	go test -count=1 -v "${pkgs[@]}" >"$out" 2>&1
	rc=$?
	# Paket paket test listesi. go test -v birden cok pakette her paketin
	# ciktisini paket bitince toptan basar; paketin "ok/FAIL" satiri en sonda.
	awk -v G="$G" -v R="$R" -v Y="$Y" -v B="$B" -v D="$D" -v N="$N" '
		/^--- (PASS|FAIL|SKIP): / {
			st = $2; sub(":", "", st); name = $3
			c = (st == "PASS") ? G "gecti    " N : (st == "FAIL") ? R "BASARISIZ" N : Y "atlandi  " N
			buf = buf sprintf("    %s %s\n", c, name); next
		}
		/^(ok|FAIL|\?) / {
			pkg = $2; sub(".*/internal/", "internal/", pkg)
			if ($1 == "?") { printf "%s%s%s %s(test dosyasi yok)%s\n", B, pkg, N, D, N }
			else { printf "%s%s%s\n%s", B, pkg, N, buf }
			buf = ""
		}' "$out"
	# Ajanin bes senaryodaki sonucu tek tabloda.
	if grep -q '^=== RUN   TestScenarios/' "$out"; then
		echo
		echo "${B}Senaryo ozeti${N} ${D}(ayrinti: ./scripts/test.sh senaryolar)${N}"
		awk -v G="$G" -v R="$R" -v Y="$Y" -v N="$N" '
			/^=== RUN   TestScenarios\// { cur = $3; sub("TestScenarios/", "", cur); order[++n] = cur }
			cur != "" && /: karar  : / { v = $0; sub(/.*karar  : /, "", v); karar[cur] = v }
			cur != "" && /: teshis : / { v = $0; sub(/.*teshis : /, "", v); teshis[cur] = v }
			cur != "" && /: kapi   : / { v = $0; sub(/.*kapi   : /, "", v); sub(/ --.*/, "", v); kapi[cur] = v }
			/^    --- (PASS|FAIL|SKIP): TestScenarios\// {
				s = $3; sub("TestScenarios/", "", s); st = $2; sub(":", "", st); sonuc[s] = st
			}
			END {
				printf "    %-10s %-19s %-8s %-9s %s\n", "SENARYO", "TESHIS", "KARAR", "KAPI", "TEST"
				for (i = 1; i <= n; i++) {
					s = order[i]; st = sonuc[s]
					c = (st == "PASS") ? G "gecti" N : (st == "FAIL") ? R "BASARISIZ" N : Y "atlandi" N
					printf "    %-10s %-19s %-8s %-9s %s\n", s, teshis[s], karar[s], kapi[s], c
				}
			}' "$out"
	fi
	local pass skip fail
	pass=$(grep -cE '^--- PASS' "$out")
	skip=$(grep -cE '^--- SKIP' "$out")
	fail=$(grep -cE '^--- FAIL' "$out")
	echo
	echo "${B}Ozet:${N} ${G}${pass} gecti${N}, ${Y}${skip} atlandi${N}, ${R}${fail} basarisiz${N}"
	if ((fail > 0)); then
		echo
		grep -E -B2 -A12 '^\s*--- FAIL' "$out" | pretty
	fi
	rm -f "$out"
	return "$rc"
}

case ${1:-} in
	"") all_tests ;;
	senaryo|senaryolar)
		[[ ${2:-} == yama ]] || YAMA=0
		scenarios
		;;
	metrik|metrikler)
		d=$(mktemp -d)
		trap 'rm -rf "$d"' EXIT
		echo "${B}1) Ajan bes senaryoda kosuyor${N} ${D}(gercek uretici + sablon + np-guard kapisi; kumeye uygulama yok)${N}"
		AJAN_SONUC_DIZIN=$d go test ./internal/agent -run TestScenarios -count=1 >/dev/null || die "ajanin senaryo testi basarisiz (ayrinti: ./scripts/test.sh senaryolar)"
		( cd "$d" && find . -name result.json | sort | sed 's|^\./|    |' )
		echo
		echo "${B}2) Metrikler${N} ${D}(go run ./cmd/metrics -runs <dizin>)${N}"
		go run ./cmd/metrics -runs "$d"
		echo
		echo "${D}not: kume olmadan kosuldugu icin SONUC ve MTTR bos; UPR/PMR 'yama uygulanmis olsaydi' varsayimiyla np-guard'dan.${N}"
		;;
	-h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//' ;;
	*)
		[[ " ${SCENARIOS[*]} " == *" $1 "* ]] || die "bilinmeyen senaryo '$1' (${SCENARIOS[*]})"
		scenarios "$1"
		;;
esac
