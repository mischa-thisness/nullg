#!/usr/bin/env bash
# NullG v3.2 Executable Negative Controls for `net-policy-core`
#
# Proves falsifiable runtime firewall enforcement beyond Lean 4 AST theorems:
#   1. Policy compiler negative controls: rejects v0 exceptions, LanWanAny mesh,
#      dport 0, and 0.0.0.0/0 DiagTb4 rules fail-closed.
#   2. Syntax/kernel parser validation (`nft -c -f`) for v0, mesh-tailscale, and
#      dev-diag-tb4 compiled rulesets (inside `unshare -Urn` when non-root).
#   3. Live dual-netns (`unshare -Urn` + isolated peer netns connected via veth
#      pairs `veth-lan`, `tailscale0`, and `thunderbolt0`) packet tests:
#      - v0-strict: loopback TCP succeeds; `veth-lan` TCP & UDP and `tailscale0`
#        TCP are ACTIVELY DROPPED (timeout + kernel `nullg-input-default-drop`
#        nft counter verified).
#      - mesh-tailscale: `tailscale0` reaches ONLY the explicitly allowed port;
#        disallowed port on `tailscale0` and allowed port on `veth-lan` are
#        ACTIVELY DROPPED.
#      - dev-diag-tb4: `thunderbolt0` admits ONLY exact pinned peer->local TCP
#        port; spoofed source IP on `thunderbolt0` and `veth-lan` are DROPPED.
#
# Uses strictly RFC 5737 documentation subnets (192.0.2.0/24, 198.51.100.0/24,
# 203.0.113.0/24) — zero private/real network addresses.

set -euo pipefail

export PATH="/usr/sbin:/sbin:${PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
RENDER_BIN=""
SKIP_LIVE_NETNS=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --render-bin)
            RENDER_BIN="$2"
            shift 2
            ;;
        --syntax-only)
            SKIP_LIVE_NETNS=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--render-bin <path/to/render_nft>] [--syntax-only]"
            exit 0
            ;;
        *)
            echo "error: unknown argument '$1'" >&2
            exit 2
            ;;
    esac
done

for cmd in nft python3 unshare ip nsenter; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "FAIL: required Linux tool '$cmd' not found in PATH" >&2
        exit 1
    fi
done

if [[ -z "${RENDER_BIN}" ]]; then
    echo "[1/4] Building net-policy-core render_nft example..."
    (cd "${REPO_ROOT}" && cargo build -q -p net-policy-core --example render_nft)
    RENDER_BIN="${REPO_ROOT}/target/debug/examples/render_nft"
fi

if [[ ! -x "${RENDER_BIN}" ]]; then
    echo "FAIL: render_nft binary not executable at '${RENDER_BIN}'" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d -t nullg-nft-negctrl.XXXXXX)"
cleanup_outer() {
    rm -rf "${TMP_DIR}"
}
trap cleanup_outer EXIT

echo "[2/4] Running compile_policy fail-closed negative controls..."
expect_fail() {
    local label="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        echo "  [FAIL] expected rejection, but succeeded: ${label}" >&2
        exit 1
    else
        echo "  [PASS] rejected as required: ${label}"
    fi
}

expect_fail "v0 rejects any ingress exception (--dport 22)" \
    "${RENDER_BIN}" v0 --dport 22
expect_fail "mesh rejects LanWanAny interface class" \
    "${RENDER_BIN}" mesh --iface-class lan-wan --dport 18443
expect_fail "mesh rejects port 0" \
    "${RENDER_BIN}" mesh --dport 0
expect_fail "mesh rejects ICMP ingress" \
    "${RENDER_BIN}" mesh --proto icmp --dport 18443
expect_fail "diag-tb4 rejects 0.0.0.0/0 source" \
    "${RENDER_BIN}" diag-tb4 --src 0.0.0.0 --dst 203.0.113.1 --dport 18022
expect_fail "diag-tb4 rejects 0.0.0.0/0 destination" \
    "${RENDER_BIN}" diag-tb4 --src 203.0.113.2 --dst 0.0.0.0 --dport 18022
expect_fail "diag-tb4 rejects UDP" \
    "${RENDER_BIN}" diag-tb4 --proto udp --src 203.0.113.2 --dst 203.0.113.1 --dport 18022

echo "[3/4] Rendering canonical v0, mesh-tailscale, and dev-diag-tb4 rulesets + nft -c -f check..."
"${RENDER_BIN}" v0 --flush --drop-counter > "${TMP_DIR}/v0.nft"
"${RENDER_BIN}" mesh --proto tcp --dport 18443 --iface tailscale0 --flush --drop-counter > "${TMP_DIR}/mesh.nft"
"${RENDER_BIN}" diag-tb4 --src 203.0.113.2 --dst 203.0.113.1 --dport 18022 --iface thunderbolt0 --flush --drop-counter > "${TMP_DIR}/diag-tb4.nft"

for f in v0.nft mesh.nft diag-tb4.nft; do
    if [[ "$(id -u)" -eq 0 ]]; then
        nft -c -f "${TMP_DIR}/${f}"
    else
        unshare -Urn nft -c -f "${TMP_DIR}/${f}"
    fi
    echo "  [PASS] nft -c -f validated ${f}"
done

if [[ "${SKIP_LIVE_NETNS}" -eq 1 ]]; then
    echo "PASS: syntax and compiler negative controls succeeded (--syntax-only)"
    exit 0
fi

echo "[4/4] Running live unprivileged network-namespace (unshare -Urn) packet-drop controls..."

cat > "${TMP_DIR}/probe_helper.py" <<'PYEOF'
#!/usr/bin/env python3
import socket
import sys
import threading
import time

def run_server(tcp_ports, udp_ports):
    sockets = []

    def tcp_loop(sock):
        while True:
            try:
                conn, _ = sock.accept()
                conn.sendall(b"NULLG_OK\n")
                conn.close()
            except OSError:
                break

    def udp_loop(sock):
        while True:
            try:
                data, addr = sock.recvfrom(1024)
                sock.sendto(b"NULLG_UDP_OK:" + data, addr)
            except OSError:
                break

    for p in tcp_ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", p))
        s.listen(16)
        sockets.append(s)
        t = threading.Thread(target=tcp_loop, args=(s,), daemon=True)
        t.start()

    for p in udp_ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", p))
        sockets.append(s)
        t = threading.Thread(target=udp_loop, args=(s,), daemon=True)
        t.start()

    print("READY", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for s in sockets:
            s.close()

def probe_tcp(dst_ip, port, timeout_s, src_ip=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        if src_ip:
            s.bind((src_ip, 0))
        s.connect((dst_ip, port))
        data = s.recv(64)
        return "ALLOW" if b"NULLG_OK" in data else "OTHER"
    except socket.timeout:
        return "DROP_TIMEOUT"
    except ConnectionRefusedError:
        return "REFUSED"
    except OSError as exc:
        return f"ERR:{exc.errno}"
    finally:
        s.close()

def probe_udp(dst_ip, port, timeout_s, src_ip=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout_s)
    try:
        if src_ip:
            s.bind((src_ip, 0))
        s.sendto(b"ping", (dst_ip, port))
        data, _ = s.recvfrom(64)
        return "ALLOW" if b"NULLG_UDP_OK" in data else "OTHER"
    except socket.timeout:
        return "DROP_TIMEOUT"
    except OSError as exc:
        return f"ERR:{exc.errno}"
    finally:
        s.close()

if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "server":
        tcp_ports = [int(x) for x in sys.argv[2].split(",") if x]
        udp_ports = [int(x) for x in sys.argv[3].split(",") if x]
        run_server(tcp_ports, udp_ports)
    elif mode == "tcp":
        src = sys.argv[5] if len(sys.argv) > 5 else None
        print(probe_tcp(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), src))
    elif mode == "udp":
        src = sys.argv[5] if len(sys.argv) > 5 else None
        print(probe_udp(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), src))
    else:
        sys.exit(2)
PYEOF
chmod +x "${TMP_DIR}/probe_helper.py"

cat > "${TMP_DIR}/netns_driver.sh" <<'SHEOF'
#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/sbin:/sbin:${PATH}"

TMP_DIR="$1"
PEER_PID=""
SRV_PID=""

cleanup() {
    if [[ -n "${SRV_PID}" ]]; then kill "${SRV_PID}" 2>/dev/null || true; fi
    if [[ -n "${PEER_PID}" ]]; then kill "${PEER_PID}" 2>/dev/null || true; fi
}
trap cleanup EXIT

# Spawn isolated peer netns inside the same unprivileged userns
unshare -n sleep 300 &
PEER_PID=$!

# Wait until child netns is distinct
SELF_NS="$(readlink /proc/self/ns/net)"
for _ in $(seq 1 50); do
    if [[ -e "/proc/${PEER_PID}/ns/net" ]]; then
        CHILD_NS="$(readlink "/proc/${PEER_PID}/ns/net")"
        if [[ "${CHILD_NS}" != "${SELF_NS}" ]]; then
            break
        fi
    fi
    sleep 0.05
done

# Create 3 veth pairs: veth-lan (untrusted LAN/WAN), tailscale0 (mesh), thunderbolt0 (dev diag)
ip link set lo up

ip link add veth-lan type veth peer name peer-lan
ip link set peer-lan netns "${PEER_PID}"
ip addr add 192.0.2.1/24 dev veth-lan
ip link set veth-lan up

ip link add tailscale0 type veth peer name peer-ts
ip link set peer-ts netns "${PEER_PID}"
ip addr add 198.51.100.1/24 dev tailscale0
ip link set tailscale0 up

ip link add thunderbolt0 type veth peer name peer-tb4
ip link set peer-tb4 netns "${PEER_PID}"
ip addr add 203.0.113.1/24 dev thunderbolt0
ip link set thunderbolt0 up

# Configure peer namespace (RFC 5737 TEST-NET-1/2/3 only)
nsenter -t "${PEER_PID}" -n ip link set lo up
nsenter -t "${PEER_PID}" -n ip addr add 192.0.2.2/24 dev peer-lan
nsenter -t "${PEER_PID}" -n ip link set peer-lan up
nsenter -t "${PEER_PID}" -n ip addr add 198.51.100.2/24 dev peer-ts
nsenter -t "${PEER_PID}" -n ip link set peer-ts up
nsenter -t "${PEER_PID}" -n ip addr add 203.0.113.2/24 dev peer-tb4
nsenter -t "${PEER_PID}" -n ip addr add 203.0.113.9/24 dev peer-tb4
nsenter -t "${PEER_PID}" -n ip link set peer-tb4 up

# Start DUT listeners across all test ports
python3 "${TMP_DIR}/probe_helper.py" server "18080,18443,18444,18022" "18081" > "${TMP_DIR}/srv.out" &
SRV_PID=$!
for _ in $(seq 1 50); do
    if grep -q "READY" "${TMP_DIR}/srv.out" 2>/dev/null; then
        break
    fi
    sleep 0.05
done

assert_eq() {
    local label="$1"
    local actual="$2"
    local expected="$3"
    if [[ "${actual}" != "${expected}" ]]; then
        echo "  [FAIL] ${label}: expected '${expected}', got '${actual}'" >&2
        nft list ruleset >&2 || true
        exit 1
    fi
    echo "  [PASS] ${label}: ${actual}"
}

extract_counter_pkts() {
    local comment_tag="$1"
    nft list table inet nullg_filter | awk -v tag="${comment_tag}" '
        index($0, tag) > 0 {
            for (i = 1; i <= NF; i++) {
                if ($i == "packets") { print $(i+1); exit }
            }
        }
    '
}

# --- Phase A: v0-strict ---
echo "  -- Phase A: v0-strict (default-deny all non-loopback) --"
nft -f "${TMP_DIR}/v0.nft"

res="$(python3 "${TMP_DIR}/probe_helper.py" tcp 127.0.0.1 18080 1.0)"
assert_eq "v0 loopback TCP 127.0.0.1:18080 (positive control)" "${res}" "ALLOW"

res="$(nsenter -t "${PEER_PID}" -n python3 "${TMP_DIR}/probe_helper.py" tcp 192.0.2.1 18080 1.0)"
assert_eq "v0 veth-lan TCP 192.0.2.1:18080 (dropped)" "${res}" "DROP_TIMEOUT"

res="$(nsenter -t "${PEER_PID}" -n python3 "${TMP_DIR}/probe_helper.py" udp 192.0.2.1 18081 0.8)"
assert_eq "v0 veth-lan UDP 192.0.2.1:18081 (dropped)" "${res}" "DROP_TIMEOUT"

res="$(nsenter -t "${PEER_PID}" -n python3 "${TMP_DIR}/probe_helper.py" tcp 198.51.100.1 18080 1.0)"
assert_eq "v0 tailscale0 TCP 198.51.100.1:18080 (dropped)" "${res}" "DROP_TIMEOUT"

drop_pkts="$(extract_counter_pkts "nullg-input-default-drop")"
if [[ -z "${drop_pkts}" || "${drop_pkts}" -lt 3 ]]; then
    echo "  [FAIL] expected nft nullg-input-default-drop packets >= 3, got '${drop_pkts}'" >&2
    nft list table inet nullg_filter >&2
    exit 1
fi
echo "  [PASS] v0 nft kernel drop counter verified (packets=${drop_pkts})"

# --- Phase B: mesh-tailscale (tcp/18443 on tailscale0 ONLY) ---
echo "  -- Phase B: mesh-tailscale (scoped strictly to tailscale0 tcp/18443) --"
nft -f "${TMP_DIR}/mesh.nft"

res="$(python3 "${TMP_DIR}/probe_helper.py" tcp 127.0.0.1 18444 1.0)"
assert_eq "mesh loopback TCP 127.0.0.1:18444 (positive control)" "${res}" "ALLOW"

res="$(nsenter -t "${PEER_PID}" -n python3 "${TMP_DIR}/probe_helper.py" tcp 198.51.100.1 18443 1.0)"
assert_eq "mesh tailscale0 allowed TCP 198.51.100.1:18443" "${res}" "ALLOW"

res="$(nsenter -t "${PEER_PID}" -n python3 "${TMP_DIR}/probe_helper.py" tcp 198.51.100.1 18444 1.0)"
assert_eq "mesh tailscale0 disallowed port 18444 (dropped)" "${res}" "DROP_TIMEOUT"

res="$(nsenter -t "${PEER_PID}" -n python3 "${TMP_DIR}/probe_helper.py" tcp 192.0.2.1 18443 1.0)"
assert_eq "mesh veth-lan same port 18443 (dropped)" "${res}" "DROP_TIMEOUT"

mesh_acc="$(extract_counter_pkts "nullg-mesh-tailscale")"
mesh_drop="$(extract_counter_pkts "nullg-input-default-drop")"
if [[ -z "${mesh_acc}" || "${mesh_acc}" -lt 1 || -z "${mesh_drop}" || "${mesh_drop}" -lt 2 ]]; then
    echo "  [FAIL] mesh counters unexpected: accept='${mesh_acc}', drop='${mesh_drop}'" >&2
    nft list table inet nullg_filter >&2
    exit 1
fi
echo "  [PASS] mesh nft counters verified (tailscale0_accept=${mesh_acc}, default_drop=${mesh_drop})"

# --- Phase C: dev-diag-tb4 (exact peer 203.0.113.2 -> 203.0.113.1:18022 on thunderbolt0) ---
echo "  -- Phase C: dev-diag-tb4 (pinned peer->local IPv4 TCP on thunderbolt0 ONLY) --"
nft -f "${TMP_DIR}/diag-tb4.nft"

res="$(nsenter -t "${PEER_PID}" -n python3 "${TMP_DIR}/probe_helper.py" tcp 203.0.113.1 18022 1.0 203.0.113.2)"
assert_eq "diag-tb4 pinned peer 203.0.113.2 -> 203.0.113.1:18022" "${res}" "ALLOW"

res="$(nsenter -t "${PEER_PID}" -n python3 "${TMP_DIR}/probe_helper.py" tcp 203.0.113.1 18022 1.0 203.0.113.9)"
assert_eq "diag-tb4 unpinned peer 203.0.113.9 -> 203.0.113.1:18022 (dropped)" "${res}" "DROP_TIMEOUT"

res="$(nsenter -t "${PEER_PID}" -n python3 "${TMP_DIR}/probe_helper.py" tcp 192.0.2.1 18022 1.0)"
assert_eq "diag-tb4 veth-lan port 18022 (dropped)" "${res}" "DROP_TIMEOUT"

diag_acc="$(extract_counter_pkts "nullg-diag-tb4")"
diag_drop="$(extract_counter_pkts "nullg-input-default-drop")"
if [[ -z "${diag_acc}" || "${diag_acc}" -lt 1 || -z "${diag_drop}" || "${diag_drop}" -lt 2 ]]; then
    echo "  [FAIL] diag-tb4 counters unexpected: accept='${diag_acc}', drop='${diag_drop}'" >&2
    nft list table inet nullg_filter >&2
    exit 1
fi
echo "  [PASS] diag-tb4 nft counters verified (diag_accept=${diag_acc}, default_drop=${diag_drop})"
SHEOF
chmod +x "${TMP_DIR}/netns_driver.sh"

if [[ "$(id -u)" -eq 0 ]]; then
    unshare -n bash "${TMP_DIR}/netns_driver.sh" "${TMP_DIR}"
else
    unshare -Urn bash "${TMP_DIR}/netns_driver.sh" "${TMP_DIR}"
fi

echo "PASS: all net-policy-core executable nftables negative controls passed!"
