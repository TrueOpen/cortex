#!/usr/bin/env bash
# Run as root on a throwaway Linux VM without a GPU. Covers what does not need
# one: the refusal, then the whole install against a fake nvidia-smi and a stub
# engine, running it again, start and stop, rollback. It never registers
# anything on chain; the default operator is a made-up address nobody has a key for.
#   tests/e2e_no_gpu.sh <bin dir with cortexd and cortexctl> <network file>
set -uo pipefail
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
bin=$1 net=$2 work=$(mktemp -d) root=/opt/trueopen-e2e
op=${E2E_OPERATOR:-trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95}
bad=0
ok() { if "${@:2}"; then echo "PASS $1"; else echo "FAIL $1"; bad=1; fi; }
has() { grep -qF -- "$2" "$1"; }
args=(--root "$root" --network "$work/net.json" --operator "$op" --public-host 203.0.113.7 --bin-dir "$bin")
unset_gpu=$PATH

# A stub engine package.
mkdir -p "$work/engine/bin"
printf '#!/bin/sh\ntouch "$1/env-ready"\n' > "$work/engine/bin/install"
printf '#!/bin/sh\necho "stub engine for $TRUEOPEN_ENGINE_ENTRIES on $TRUEOPEN_ENGINE_LISTEN"\nexec sleep 1000000\n' > "$work/engine/bin/start"
chmod +x "$work"/engine/bin/*
tar -C "$work/engine" -czf "$work/engine.tgz" bin
chmod 755 "$work"
python3 - "$net" "$work" <<'P'
import hashlib, json, sys
net, work = json.load(open(sys.argv[1])), sys.argv[2]
json.dump(net, open(work + "/net-no-engine.json", "w"))
net["engines"] = {"speech": {"url": work + "/engine.tgz", "sha256": hashlib.sha256(open(work + "/engine.tgz", "rb").read()).hexdigest()}}
json.dump(net, open(work + "/net.json", "w"))
P

echo "== no GPU"
"$here/install.sh" "${args[@]}" > "$work/1" 2>&1; rc=$?
ok "install refuses without a GPU" test "$rc" = 2
ok "and says so in both languages" sh -c "grep -q 没有检测到 '$work/1' && grep -q 'No NVIDIA GPU detected' '$work/1'"
ok "and changed nothing" test ! -e "$root"

echo "== fake GPU"
mkdir -p "$work/fake"
cat > "$work/fake/nvidia-smi" <<'S'
#!/bin/sh
case "$*" in
*query-gpu*) echo "0, ${FAKE_GPU:-NVIDIA RTX PRO 6000 Blackwell Server Edition}, 97887, 97000, 595.112.07" ;;
*) echo "| NVIDIA-SMI 595.112.07   Driver Version: 595.112.07   CUDA Version: 13.0 |" ;;
esac
S
chmod +x "$work/fake/nvidia-smi"
export PATH="$work/fake:$PATH"
FAKE_GPU="NVIDIA RTX PRO 6000 Blackwell Workstation Edition" "$here/install.sh" "${args[@]}" > "$work/2" 2>&1; rc=$?
ok "install refuses an uncalibrated edition" sh -c "[ $rc = 2 ] && grep -q 未支持 '$work/2'"
sed_table() { python3 - "$here/support-table.json" "$work/table.json" <<'P'
# This VM is smaller than a real host: only the RAM and disk needs are lowered.
import json, sys
t = json.load(open(sys.argv[1]))
for m in t["models"]:
    m["needs"].update(ram_gb=2, disk_gb=12)
json.dump(t, open(sys.argv[2], "w"))
P
}
sed_table
args+=(--table "$work/table.json" --models qwen3-tts-1.7b-speech)
"$here/install.sh" "${args[@]}" > "$work/3" 2>&1; rc=$?
ok "install refuses an ask_first pair" sh -c "[ $rc = 2 ] && grep -q ask-first '$work/3'"
args+=(--accept-ask-first)
"$here/install.sh" "${args[@]/net.json/net-no-engine.json}" > "$work/4" 2>&1; rc=$?
ok "install refuses without an engine package" sh -c "[ $rc = 2 ] && grep -q engines.speech '$work/4' && [ ! -e $root ]"
"$here/install.sh" "${args[@]}" > "$work/5" 2>&1; rc=$?
ok "install finishes" test "$rc" = 0
[ "$rc" = 0 ] || tail -30 "$work/5"
ok "keys are 0600 and owned by the service user" sh -c "[ -z \"\$(find $root/keys $root/secrets -type f \\( ! -perm 600 -o ! -user trueopen \\))\" ] && [ \$(find $root/keys -type f | wc -l) = 3 ]"
leak=0
for f in "$root"/keys/password "$root"/secrets/loopback "$root"/secrets/api_key "$root"/secrets/verifier_token; do
	for out in "$work"/[1-9]; do if grep -qF -- "$(cat "$f")" "$out"; then leak=1; fi; done
done
ok "no secret in the output" test "$leak" = 0
ok "next steps are printed" has "$work/5" "noded tx hub stake-service $op"
service=$(python3 -c "import json; print(json.load(open('$root/keys/registration.json'))['service_address'])")
ok "and fund the service address" has "$work/5" "noded tx bank send <operator-key> $service "

key=$(sha256sum "$root/keys/service.json")
"$here/install.sh" "${args[@]}" > "$work/6" 2>&1; rc=$?
ok "install runs again" test "$rc" = 0
ok "and keeps the key" test "$key" = "$(sha256sum "$root/keys/service.json")"

echo "== cortexd accepts the configuration"
# The operator is not on chain, so cortexd must get past its configuration and
# its key and stop at the identity lookup. Going further needs a registered node.
"$here/node.sh" prepare-ram --root "$root"
(cd "$root" && timeout 60 setpriv --reuid trueopen --regid trueopen --clear-groups env HOME="$root/data" "$root/bin/cortexd" -config "$root/etc/cortexd.yaml") > "$work/cortexd" 2>&1
ok "cortexd loads the configuration and the key" has "$work/cortexd" "signer loaded key"
ok "and stops because the operator is not registered" has "$work/cortexd" "resolve current service identity"

echo "== start"
"$here/node.sh" start --root "$root" > "$work/7" 2>&1; rc=$?
ok "start refuses an operator that is not set up for this node" sh -c "[ $rc = 2 ] && grep -q '不合格/fail  \\[bond\\]' '$work/7'"
ok "and a service address without an account" grep -q '不合格/fail  \[service-account\]' "$work/7"
if [ -d /run/systemd/system ]; then
	systemd-analyze verify /etc/systemd/system/trueopen-trueopen-e2e-*.service > "$work/verify" 2>&1
	ok "systemd accepts the units" sh -c "! grep -E 'trueopen-e2e.*(Unknown|Failed|Invalid|ignoring)' '$work/verify'"
	systemctl start trueopen-trueopen-e2e-{engine,tunnel,gate}.service
	sleep 25
	ok "engine, tunnel and gate stay up under systemd" systemctl is-active trueopen-trueopen-e2e-{engine,tunnel,gate}.service
	ok "the gate opens" has "$root/run/intake.json" '"accept": true'
	"$here/node.sh" stop --root "$root" > /dev/null 2>&1; rc=$?
	ok "stop refuses before a pause" test "$rc" = 2
	"$here/node.sh" pause --root "$root" > /dev/null; sleep 6
	ok "pause closes it" has "$root/run/intake.json" "paused by the operator"
	"$here/node.sh" rollback --root "$root" > "$work/8" 2>&1; rc=$?
	ok "rollback refuses while running" test "$rc" = 2
	"$here/node.sh" stop --root "$root" > /dev/null 2>&1
else
	PYTHONPATH="$root/lib" python3 -m onboard supervise --root "$root" > "$work/sup" 2>&1 &
	sup=$!
	sleep 25
	"$here/node.sh" status --root "$root" > "$work/8" 2>&1
	ok "engine, tunnel and gate stay up under the supervisor" sh -c "grep -q 'engine: active' '$work/8' && grep -q 'tunnel: active' '$work/8' && grep -q 'gate: active' '$work/8'"
	ok "the gate opens" has "$root/run/intake.json" '"accept": true'
	kill -9 "$(cat "$root/run/engine.pid" 2>/dev/null || pgrep -u trueopen -x sleep | head -1)"; sleep 5
	ok "a killed engine comes back" pgrep -u trueopen -x sleep
	"$here/node.sh" stop --root "$root" --force; wait $sup
	ok "stop leaves no process" sh -c "! pgrep -u trueopen"
fi
"$here/node.sh" rollback --root "$root" --purge-weights > "$work/9" 2>&1; rc=$?
ok "rollback" test "$rc" = 0
ok "rollback keeps the keys and removes the rest" sh -c "[ -f $root/keys/service.json ] && [ ! -e $root/bin ] && [ ! -e $root/etc ] && [ ! -e $root/weights ] && ! ls /etc/systemd/system/trueopen-trueopen-e2e-* 2>/dev/null"
PATH=$unset_gpu
echo "work files: $work"
exit $bad
