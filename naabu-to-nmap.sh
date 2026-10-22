#!/usr/bin/env bash
# naabu-to-nmap.sh — fast port discovery, then nmap service/script scans
# only against the ports that were actually open.
#
# TCP: naabu SYN, all ports 1-65535 -> nmap -sV -sC
#      Pass --connect for an unprivileged TCP connect scan instead.
#      CIDR targets are expanded first; naabu is always invoked with -no-stdin.
# UDP: nmap -sU discovery (top-1000 by default) -> nmap -sU -sV -sC
#      (naabu has no UDP scan type; discovery is a lightweight nmap -sU pass)
#
# Example targets.txt (SpaceX Bugcrowd in-scope CIDR — check current program scope):
#   192.31.242.0/24
#   www.spacex.com
#
# Usage:
#   sudo naabu-to-nmap.sh -l targets.txt
#   sudo naabu-to-nmap.sh -l targets.txt --tcp
#   naabu-to-nmap.sh -l targets.txt --connect
#   naabu-to-nmap.sh -l targets.txt --udp
#   naabu-to-nmap.sh -l targets.txt --udp -p 53,161,123,500,4500
#   naabu-to-nmap.sh -l targets.txt -tp 1000
#   naabu-to-nmap.sh --discover-only
#   naabu-to-nmap.sh --nmap-only -o scan-output
#
# Outputs (under ./scan-output/ by default):
#   open-ports.txt        host:port lines
#   open-ports.jsonl      JSONL for tooling
#   nmap/<host>.nmap|xml|gnmap
#   nmap-combined.txt

set -euo pipefail

usage() {
  cat <<'EOF'
naabu-to-nmap.sh — fast discovery, then nmap only on open ports

Usage:
  naabu-to-nmap.sh [options]

Options:
  -l,  --list FILE         targets file (default: ./targets.txt)
  -P,  --proto tcp|udp     protocol to scan (default: tcp)
       --tcp               shorthand for --proto tcp
       --udp               shorthand for --proto udp
  -p,  --ports SPEC        port list/range (e.g. 22,80,443 or 1-1024 or -)
  -tp, --top-ports N       top-N ports instead of the protocol default
  -o,  --outdir DIR        output directory (default: ./scan-output)
       --rate N            naabu pps (tcp) / nmap --min-rate (udp) [1000]
       --threads N         naabu worker threads (tcp only) [50]
       --timeout MS        naabu connect/syn timeout in milliseconds [1000]
       --exclude-cdn       naabu: skip full scans for CDN/WAF hosts (tcp)
       --syn               SYN scan (tcp default; needs root/CAP_NET_RAW)
       --connect           TCP connect scan instead of SYN (tcp; no root needed)
       --verify            naabu: TCP-connect verify of SYN hits (off by default)
       --interface IFACE   bind naabu/nmap to this interface (default: route iface)
       --discover-only     discovery only; do not run nmap service scans
       --naabu-only        alias for --discover-only
       --nmap-only         skip discovery; use existing open-ports.txt
  -h,  --help              show this help

Defaults:
  tcp  discovery = SYN scan, all ports (naabu -scan-type s -p 1-65535)
       SYN needs root/CAP_NET_RAW. On WSL, re-run with sudo (or pass --connect).
  udp  discovery = nmap --top-ports 1000
  nmap follow-up = -sS after SYN discovery, -sT after CONNECT
  CIDR in the targets file is expanded to individual IPs (non-canonical
  ranges like 192.31.242.10/28 are accepted; e.g. 192.31.242.0/24)
EOF
  exit "${1:-0}"
}

# --- defaults (CWD, not the script directory) ---
TARGETS="targets.txt"
OUTDIR="scan-output"
PORTS=""
TOP_PORTS=""
PROTO="tcp"
NAABU_RATE="1000"
NAABU_THREADS="50"
NAABU_TIMEOUT="1000"
EXCLUDE_CDN=0
# naabu 2.6.x defaults to CONNECT ("c"); pin SYN ("s") unless --connect.
NAABU_SCAN_TYPE="s"
NAABU_VERIFY=0
NAABU_IFACE=""
USER_IFACE=""               # set only when --interface is passed
MODE="full"                 # full | discover-only | nmap-only

while [[ $# -gt 0 ]]; do
  case "$1" in
    -l|--list) TARGETS="$2"; shift 2 ;;
    -P|--proto)
      PROTO="${2,,}"
      shift 2
      ;;
    --tcp) PROTO="tcp"; shift ;;
    --udp) PROTO="udp"; shift ;;
    -p|--ports) PORTS="$2"; shift 2 ;;
    -tp|--top-ports) TOP_PORTS="$2"; shift 2 ;;
    -o|--outdir) OUTDIR="$2"; shift 2 ;;
    --rate) NAABU_RATE="$2"; shift 2 ;;
    --threads) NAABU_THREADS="$2"; shift 2 ;;
    --timeout) NAABU_TIMEOUT="$2"; shift 2 ;;
    --exclude-cdn) EXCLUDE_CDN=1; shift ;;
    --connect) NAABU_SCAN_TYPE="c"; shift ;;
    --syn) NAABU_SCAN_TYPE="s"; shift ;;
    --verify) NAABU_VERIFY=1; shift ;;
    --interface) USER_IFACE="$2"; NAABU_IFACE="$2"; shift 2 ;;
    --discover-only|--naabu-only) MODE="discover-only"; shift ;;
    --nmap-only) MODE="nmap-only"; shift ;;
    -h|--help) usage 0 ;;
    *) echo "[!] Unknown arg: $1" >&2; usage 1 ;;
  esac
done

is_wsl() {
  grep -qi microsoft /proc/version 2>/dev/null \
    || grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null
}

default_iface() {
  ip -4 route show default 2>/dev/null | awk '/default/ {print $5; exit}'
}

if [[ -z "$NAABU_IFACE" ]]; then
  NAABU_IFACE="$(default_iface || true)"
fi

# SYN is always the TCP default. Warn (do not auto-switch) when we cannot
# actually send raw packets — especially on WSL, where this must be sudo.
warn_syn_privileges() {
  [[ "$PROTO" == "tcp" && "$MODE" != "nmap-only" && "$NAABU_SCAN_TYPE" == "s" ]] || return 0
  local uid="${EUID:-$(id -u)}"
  if [[ "$uid" -ne 0 ]]; then
    echo "[!] SYN scan is the default and needs root (CAP_NET_RAW)." >&2
    if is_wsl; then
      echo "[!] WSL detected — re-run with sudo, or pass --connect for an unprivileged TCP connect scan." >&2
    else
      echo "[!] Re-run with sudo for a real SYN scan, or pass --connect." >&2
    fi
  elif is_wsl; then
    echo "[*] WSL + SYN: if results look empty, Hyper-V NAT may be dropping SYN-ACKs; try --connect." >&2
  fi
}

case "$PROTO" in
  tcp|udp) ;;
  *) echo "[!] --proto must be tcp or udp (got: $PROTO)" >&2; usage 1 ;;
esac

warn_syn_privileges

if [[ -n "$PORTS" && -n "$TOP_PORTS" ]]; then
  echo "[!] use either -p/--ports or -tp/--top-ports, not both" >&2
  exit 1
fi

NAABU_BIN="${NAABU_BIN:-$(command -v naabu || true)}"
[[ -z "$NAABU_BIN" && -x "$HOME/go/bin/naabu" ]] && NAABU_BIN="$HOME/go/bin/naabu"
NMAP_BIN="${NMAP_BIN:-$(command -v nmap || true)}"

die() { echo "[!] $*" >&2; exit 1; }

need_naabu=0
need_nmap=0
if [[ "$PROTO" == "tcp" && "$MODE" != "nmap-only" ]]; then
  if [[ "$NAABU_SCAN_TYPE" == "c" ]]; then
    need_nmap=1
  else
    need_naabu=1
  fi
fi
if [[ "$PROTO" == "udp" && "$MODE" != "nmap-only" ]]; then
  need_nmap=1
fi
if [[ "$MODE" != "discover-only" ]]; then
  need_nmap=1
fi

[[ "$need_naabu" -eq 0 || -n "$NAABU_BIN" ]] || die "naabu not found (install it or set NAABU_BIN)"
[[ "$need_nmap" -eq 0 || -n "$NMAP_BIN" ]] || die "nmap not found (install it or set NMAP_BIN)"

if [[ "$MODE" != "nmap-only" ]]; then
  [[ -f "$TARGETS" ]] || die "targets file not found: $TARGETS"
fi

mkdir -p "$OUTDIR/nmap"

OPEN_TXT="$OUTDIR/open-ports.txt"
OPEN_JSON="$OUTDIR/open-ports.jsonl"
# keep the old filename as a copy so older follow-on scripts still work
LEGACY_TXT="$OUTDIR/naabu-results.txt"
DISCOVER_LOG="$OUTDIR/discover.log"
NMAP_LOG="$OUTDIR/nmap.log"
CLEAN_TARGETS="$OUTDIR/targets.clean"

# nmap service-scan flags; scan type is added in run_nmap based on PROTO / WSL
# Do not pass --open here: phase 2 is already restricted to discovered ports,
# and --open will drop the whole host if a single follow-up probe is missed.
NMAP_SVC_ARGS=(-sV -sC -Pn -n --reason -T4 -vv --stats-every 30s --max-retries 2 --min-rtt-timeout 50ms --max-rtt-timeout 800ms)

count_nonempty() {
  local f="$1"
  [[ -f "$f" ]] || { echo 0; return; }
  grep -cve '^\s*$' "$f" 2>/dev/null || echo 0
}

is_ipv4() {
  [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]
}

# nmap -e <iface> binds *DNS* to that iface too. On WSL2 that makes
# hostname targets fail ("Failed to resolve") and nmap scans 0 hosts.
# Resolve with the OS resolver, then pass the IP to nmap.
resolve_ipv4() {
  local host="$1" ip
  if is_ipv4 "$host"; then
    printf '%s\n' "$host"
    return 0
  fi
  ip=$(getent ahostsv4 "$host" 2>/dev/null | awk '{print $1; exit}')
  if [[ -n "$ip" ]]; then
    printf '%s\n' "$ip"
    return 0
  fi
  python3 -c 'import socket, sys
try:
    print(socket.getaddrinfo(sys.argv[1], None, socket.AF_INET)[0][4][0])
except OSError:
    raise SystemExit(1)
' "$host" 2>/dev/null
}

# Auto-detected default iface is for naabu. nmap only gets -e when the
# caller passed --interface; otherwise nmap follows the routing table
# and can still resolve hostnames.
nmap_iface_args() {
  if [[ -n "$USER_IFACE" ]]; then
    printf '%s\n' -e "$USER_IFACE"
  fi
}

prep_targets() {
  # Strip comments, blanks, and Windows CR so a Notepad-edited list still works.
  # Expand CIDR (including non-canonical like 192.31.242.10/28) to host IPs —
  # naabu's ranger silently drops some unaligned CIDRs.
  local raw="${CLEAN_TARGETS}.raw"
  grep -vE '^\s*(#|$)' "$TARGETS" | sed 's/[[:space:]]*#.*//' | tr -d '\r' | sed '/^$/d' >"$raw"
  [[ -s "$raw" ]] || die "no usable targets in $TARGETS"
  python3 - "$CLEAN_TARGETS" "$raw" <<'PY'
import ipaddress, sys
out_path, in_path = sys.argv[1], sys.argv[2]
seen = set()
rows = []
with open(in_path, encoding="utf-8") as fh:
    for line in fh:
        token = line.strip()
        if not token:
            continue
        try:
            if "/" in token:
                ips = [str(ip) for ip in ipaddress.ip_network(token, strict=False)]
            else:
                ips = [str(ipaddress.ip_address(token))]
        except ValueError:
            ips = [token]
        for ip in ips:
            if ip not in seen:
                seen.add(ip)
                rows.append(ip)
with open(out_path, "w", encoding="utf-8") as out:
    out.write("\n".join(rows))
    if rows:
        out.write("\n")
PY
  [[ -s "$CLEAN_TARGETS" ]] || die "no usable targets after expanding $TARGETS"
}

write_jsonl_from_open_txt() {
  : >"$OPEN_JSON"
  local line host port
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" =~ ^# ]] && continue
    host="${line%:*}"
    port="${line##*:}"
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    printf '{"host":"%s","port":%s,"proto":"%s"}\n' "$host" "$port" "$PROTO" >>"$OPEN_JSON"
  done <"$OPEN_TXT"
  # compat copy
  cp -f "$OPEN_TXT" "$LEGACY_TXT"
}

# ---------------------------------------------------------------------------
# TCP discovery: naabu
# ---------------------------------------------------------------------------
run_naabu() {
  prep_targets
  echo "[*] Phase 1: naabu TCP port discovery"
  echo "    targets : $TARGETS ($(count_nonempty "$CLEAN_TARGETS") hosts)"
  if [[ -n "$PORTS" ]]; then
    echo "    ports   : $PORTS"
  elif [[ -n "$TOP_PORTS" ]]; then
    echo "    ports   : top-$TOP_PORTS"
  else
    echo "    ports   : all TCP ports (1-65535)"
  fi
  echo "    host disc: skipped (-Pn)"
  echo "    ip proto: IPv4 only (-iv 4)"
  echo "    output  : $OPEN_TXT"
  if [[ "$NAABU_SCAN_TYPE" == "s" ]]; then
    echo "    scan    : SYN (-scan-type s)"
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
      echo "[!] not root; naabu will fall back to CONNECT. Re-run with sudo for a real SYN scan." >&2
    fi
  else
    echo "    scan    : CONNECT (-scan-type c)"
  fi
  if [[ -n "$NAABU_IFACE" ]]; then
    echo "    iface   : $NAABU_IFACE"
  fi

  # CONNECT does not benefit from SYN-style packet retries; extra retries
  # just multiply timeout waits on filtered ranges.
  local naabu_retries=2
  if [[ "$NAABU_SCAN_TYPE" == "c" ]]; then
    naabu_retries=1
  fi
  echo "    timeout : ${NAABU_TIMEOUT}ms  retries=$naabu_retries  threads=$NAABU_THREADS  rate=$NAABU_RATE"

  local -a naabu_args=(
    -list "$CLEAN_TARGETS"
    -c "$NAABU_THREADS"
    -rate "$NAABU_RATE"
    -retries "$naabu_retries"
    -timeout "$NAABU_TIMEOUT"
    -scan-type "$NAABU_SCAN_TYPE"
    -Pn
    -no-stdin
    -iv 4
    -nc
    -v
    -o "$OPEN_TXT"
  )
  if [[ "$NAABU_VERIFY" -eq 1 ]]; then
    naabu_args+=(-verify)
    echo "    verify  : on"
  fi
  if [[ -n "$NAABU_IFACE" ]]; then
    naabu_args+=(-interface "$NAABU_IFACE")
  fi
  if [[ "$EXCLUDE_CDN" -eq 1 ]]; then
    naabu_args+=(-exclude-cdn)
  fi
  if [[ -n "$PORTS" ]]; then
    if [[ "$PORTS" == "-" ]]; then
      naabu_args+=(-p 1-65535)
    else
      naabu_args+=(-p "$PORTS")
    fi
  elif [[ -n "$TOP_PORTS" ]]; then
    naabu_args+=(-top-ports "$TOP_PORTS")
  else
    naabu_args+=(-p 1-65535)
  fi

  : >"$DISCOVER_LOG"
  set +e
  # </dev/null: naabu otherwise blocks up to 3m on a non-TTY stdin (-irt)
  "$NAABU_BIN" "${naabu_args[@]}" </dev/null 2> >(tee -a "$DISCOVER_LOG" >&2)
  local naabu_rc=$?
  set -e
  if [[ $naabu_rc -ne 0 ]]; then
    echo "[!] naabu exited with code $naabu_rc (continuing; check $DISCOVER_LOG)" >&2
  fi

  if [[ ! -s "$OPEN_TXT" ]]; then
    echo "[!] naabu produced no results. Check $DISCOVER_LOG" >&2
    : >"$OPEN_TXT"
  fi

  write_jsonl_from_open_txt
  echo "[+] discovery done: $(count_nonempty "$OPEN_TXT") open TCP port(s) -> $OPEN_TXT"
}

# ---------------------------------------------------------------------------
# TCP discovery (CONNECT): nmap -sT
# naabu CONNECT on WSL2 leaks SYN-SENT sockets and ignores -timeout, so a
# top-1000 scan of a filtered range can sit for hours. nmap's timing engine
# actually caps RTT and finishes.
# ---------------------------------------------------------------------------
run_tcp_connect_discover() {
  prep_targets
  echo "[*] Phase 1: nmap TCP CONNECT discovery (no version/scripts)"
  echo "    targets : $TARGETS ($(count_nonempty "$CLEAN_TARGETS") hosts)"
  if [[ -n "$PORTS" ]]; then
    echo "    ports   : $PORTS"
  elif [[ -n "$TOP_PORTS" ]]; then
    echo "    ports   : top-$TOP_PORTS"
  else
    echo "    ports   : all TCP ports (1-65535)"
  fi
  echo "    host disc: skipped (-Pn)"
  echo "    scan    : CONNECT (nmap -sT)"
  if is_wsl; then
    echo "    note    : WSL2 — nmap -sT instead of naabu CONNECT (SYN-SENT leak)"
  fi
  echo "    output  : $OPEN_TXT"

  local -a disc_args=(
    -sT
    -Pn
    -n
    --open
    --reason
    -T4
    -vv
    --stats-every 30s
    --max-retries 1
    --min-rtt-timeout 50ms
    --max-rtt-timeout 500ms
    --initial-rtt-timeout 200ms
    --min-rate "$NAABU_RATE"
    -iL "$CLEAN_TARGETS"
    -oA "$OUTDIR/tcp-discover"
  )
  local -a iface_args=()
  mapfile -t iface_args < <(nmap_iface_args)
  if [[ ${#iface_args[@]} -gt 0 ]]; then
    disc_args+=("${iface_args[@]}")
    echo "    iface   : $USER_IFACE"
  fi
  if [[ -n "$PORTS" ]]; then
    if [[ "$PORTS" == "-" ]]; then
      disc_args+=(-p-)
    else
      disc_args+=(-p "$PORTS")
    fi
  elif [[ -n "$TOP_PORTS" ]]; then
    disc_args+=(--top-ports "$TOP_PORTS")
  else
    disc_args+=(-p-)
  fi

  : >"$DISCOVER_LOG"
  set +e
  "$NMAP_BIN" "${disc_args[@]}" 2>&1 | tee -a "$DISCOVER_LOG"
  local nmap_rc=${PIPESTATUS[0]}
  set -e
  if [[ $nmap_rc -ne 0 ]]; then
    echo "[!] tcp connect discovery nmap exited with code $nmap_rc (continuing; check $DISCOVER_LOG)" >&2
  fi

  local gnmap="$OUTDIR/tcp-discover.gnmap"
  if [[ ! -f "$gnmap" ]]; then
    echo "[!] no grepable output from tcp connect discovery" >&2
    : >"$OPEN_TXT"
  else
    parse_gnmap_open_ports "$gnmap" "$OPEN_TXT"
  fi

  write_jsonl_from_open_txt
  echo "[+] discovery done: $(count_nonempty "$OPEN_TXT") open TCP port(s) -> $OPEN_TXT"
}

# ---------------------------------------------------------------------------
# UDP discovery: lightweight nmap -sU (no -sV / -sC)
# ---------------------------------------------------------------------------
parse_gnmap_open_ports() {
  # Write host:port from an nmap grepable file (open / open|filtered)
  # mawk-compatible: no gawk match(..., arr)
  local gnmap="$1"
  local dest="$2"
  awk '
    /^Host: / && /Ports: / {
      host=$2
      n=split($0, a, "Ports: ")
      if (n < 2) next
      rest=a[2]
      sub(/[ \t]+Ignored State:.*$/, "", rest)
      n=split(rest, ports, ",")
      for (i=1; i<=n; i++) {
        gsub(/^[ \t]+|[ \t]+$/, "", ports[i])
        # 53/open/udp//domain///   or  161/open|filtered/udp///
        split(ports[i], f, "/")
        if (f[1] ~ /^[0-9]+$/ && (f[2] == "open" || f[2] == "open|filtered")) {
          print host ":" f[1]
        }
      }
    }
  ' "$gnmap" | sort -u >"$dest"
}

run_udp_discover() {
  prep_targets
  echo "[*] Phase 1: nmap UDP port discovery (no version/scripts)"
  echo "    targets : $TARGETS ($(count_nonempty "$CLEAN_TARGETS") hosts)"
  if [[ -n "$PORTS" ]]; then
    echo "    ports   : $PORTS"
  elif [[ -n "$TOP_PORTS" ]]; then
    echo "    ports   : top-$TOP_PORTS"
  else
    echo "    ports   : top-1000 UDP (pass -p - for 1-65535)"
  fi
  echo "    host disc: skipped (-Pn)"
  echo "    output  : $OPEN_TXT"

  local -a disc_args=(
    -sU
    -Pn
    -n
    --open
    -T4
    -vv
    --stats-every 30s
    --max-retries 1
    --min-rate "$NAABU_RATE"
    -iL "$CLEAN_TARGETS"
    -oA "$OUTDIR/udp-discover"
  )
  local -a iface_args=()
  mapfile -t iface_args < <(nmap_iface_args)
  if [[ ${#iface_args[@]} -gt 0 ]]; then
    disc_args+=("${iface_args[@]}")
    echo "    iface   : $USER_IFACE"
  fi
  if [[ -n "$PORTS" ]]; then
    if [[ "$PORTS" == "-" ]]; then
      disc_args+=(-p-)
    else
      disc_args+=(-p "$PORTS")
    fi
  elif [[ -n "$TOP_PORTS" ]]; then
    disc_args+=(--top-ports "$TOP_PORTS")
  else
    disc_args+=(--top-ports 1000)
  fi

  : >"$DISCOVER_LOG"
  set +e
  "$NMAP_BIN" "${disc_args[@]}" 2>&1 | tee -a "$DISCOVER_LOG"
  local nmap_rc=${PIPESTATUS[0]}
  set -e
  if [[ $nmap_rc -ne 0 ]]; then
    echo "[!] udp discovery nmap exited with code $nmap_rc (continuing; check $DISCOVER_LOG)" >&2
  fi

  local gnmap="$OUTDIR/udp-discover.gnmap"
  if [[ ! -f "$gnmap" ]]; then
    echo "[!] no grepable output from udp discovery" >&2
    : >"$OPEN_TXT"
  else
    # Phase 2 only gets proven-open UDP. open|filtered (the usual UDP
    # no-response state) stays in udp-discover.gnmap but is not service-scanned.
    awk '
      /^Host: / && /Ports: / {
        host=$2
        n=split($0, a, "Ports: ")
        if (n < 2) next
        rest=a[2]
        sub(/[ \t]+Ignored State:.*$/, "", rest)
        n=split(rest, ports, ",")
        for (i=1; i<=n; i++) {
          gsub(/^[ \t]+|[ \t]+$/, "", ports[i])
          split(ports[i], f, "/")
          if (f[1] ~ /^[0-9]+$/ && f[2] == "open") print host ":" f[1]
        }
      }
    ' "$gnmap" | sort -u >"$OPEN_TXT"
  fi

  write_jsonl_from_open_txt
  echo "[+] discovery done: $(count_nonempty "$OPEN_TXT") open UDP port(s) -> $OPEN_TXT"
}

# ---------------------------------------------------------------------------
# Phase 2: nmap service/script scan on discovered ports only
# ---------------------------------------------------------------------------
run_nmap() {
  echo "[*] Phase 2: nmap $PROTO service/script scan on discovered ports only"
  echo "    host disc: skipped (-Pn always on)"

  if [[ ! -f "$OPEN_TXT" && -f "$LEGACY_TXT" ]]; then
    OPEN_TXT="$LEGACY_TXT"
  fi
  [[ -f "$OPEN_TXT" ]] || die "missing $OPEN_TXT — run discovery first or omit --nmap-only"

  local mapfile="$OUTDIR/host-ports.tsv"
  awk -F: '
    {
      host=$1
      port=$NF
      if (host != "" && port ~ /^[0-9]+$/) {
        if (host in ports) ports[host]=ports[host] "," port
        else ports[host]=port
        order[host]=host
      }
    }
    END {
      for (h in order) print h "\t" ports[h]
    }
  ' "$OPEN_TXT" | sort >"$mapfile"

  local hosts
  hosts=$(wc -l <"$mapfile" | tr -d ' ')
  if [[ "$hosts" -eq 0 ]]; then
    echo "[!] no host:port pairs to scan — nothing for nmap"
    return 0
  fi

  local -a nmap_args=("${NMAP_SVC_ARGS[@]}")
  if [[ "$PROTO" == "udp" ]]; then
    nmap_args=(-sU "${nmap_args[@]}")
  elif [[ "$NAABU_SCAN_TYPE" == "c" ]]; then
    # CONNECT discovery must be followed by nmap -sT. Root otherwise defaults
    # to -sS, which misses the same ports naabu SYN missed on WSL2.
    nmap_args=(-sT "${nmap_args[@]}")
  else
    nmap_args=(-sS "${nmap_args[@]}")
  fi
  local -a iface_args=()
  mapfile -t iface_args < <(nmap_iface_args)
  if [[ ${#iface_args[@]} -gt 0 ]]; then
    nmap_args+=("${iface_args[@]}")
  fi

  echo "    hosts with open ports: $hosts"
  echo "    nmap args: ${nmap_args[*]}"
  : >"$NMAP_LOG"

  local host ports safe_name nmap_rc target resolved
  while IFS=$'\t' read -r host ports; do
    [[ -z "$host" || -z "$ports" ]] && continue
    safe_name=$(echo "$host" | sed 's/[^A-Za-z0-9._-]/_/g')
    resolved=$(resolve_ipv4 "$host" || true)
    if [[ -z "$resolved" ]]; then
      echo "[!] cannot resolve $host to IPv4 — skipping nmap (see $NMAP_LOG)" >&2
      echo "[!] cannot resolve $host to IPv4" >>"$NMAP_LOG"
      continue
    fi
    target="$resolved"
    if [[ "$resolved" != "$host" ]]; then
      echo "[*] nmap ${nmap_args[*]} $host ($resolved) -p $ports"
    else
      echo "[*] nmap ${nmap_args[*]} $host -p $ports"
    fi
    set +e
    "$NMAP_BIN" "${nmap_args[@]}" \
      -p "$ports" \
      -oA "$OUTDIR/nmap/$safe_name" \
      "$target" 2>&1 | tee -a "$NMAP_LOG"
    nmap_rc=${PIPESTATUS[0]}
    set -e
    if [[ $nmap_rc -ne 0 ]]; then
      echo "[!] nmap failed for $host (exit $nmap_rc; see $NMAP_LOG)" >&2
    fi
  done <"$mapfile"

  {
    echo "# Combined nmap results index — $(date -u +%Y-%m-%dT%H:%MZ)"
    echo "# proto=$PROTO  source=$OPEN_TXT"
    for f in "$OUTDIR"/nmap/*.nmap; do
      [[ -f "$f" ]] || continue
      echo
      echo "===== $(basename "$f" .nmap) ====="
      cat "$f"
    done
  } >"$OUTDIR/nmap-combined.txt"

  echo "[+] nmap done"
  echo "    per-host : $OUTDIR/nmap/"
  echo "    combined : $OUTDIR/nmap-combined.txt"
  echo "    log      : $NMAP_LOG"
}

# ---------------------------------------------------------------------------
echo "[*] proto=$PROTO  mode=$MODE  outdir=$OUTDIR  scan-type=$NAABU_SCAN_TYPE"
run_tcp_discover() {
  if [[ "$NAABU_SCAN_TYPE" == "c" ]]; then
    run_tcp_connect_discover
  else
    run_naabu
  fi
}
case "$MODE" in
  full)
    if [[ "$PROTO" == "udp" ]]; then
      run_udp_discover
    else
      run_tcp_discover
    fi
    run_nmap
    ;;
  discover-only)
    if [[ "$PROTO" == "udp" ]]; then
      run_udp_discover
    else
      run_tcp_discover
    fi
    ;;
  nmap-only)
    run_nmap
    ;;
esac

echo
echo "[*] Finished."
echo "    open ports : cat $OPEN_TXT"
echo "    nmap XML   : ls $OUTDIR/nmap/*.xml"
echo "    combined   : $OUTDIR/nmap-combined.txt"
