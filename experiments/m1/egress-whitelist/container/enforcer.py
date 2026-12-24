#!/usr/bin/env python3
"""M1 egress enforcer for the isolated whitelist probe.

Runs in a dedicated privileged container acting as the task container's
default IPv4/IPv6 gateway.  Allowed TCP/443 traffic to allowlisted host IPs is
DNATed to a userspace SNI-checking passthrough proxy; every other outbound
destination gets an explicit REJECT (TCP) or DROP (UDP/ICMP) with a per-case
kernel LOG prefix.
"""
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

ALLOWED_HOSTS = ["open.bigmodel.cn", "github.com"]
ALLOWED_STATIC = {
    "open.bigmodel.cn": ["47.74.41.78", "47.245.63.126"],
    "github.com": [],
}
DENY_TCP = {
    "D1-git-ssh": ("github.com", 22),
    "D2a-git-http": ("github.com", 80),
    "D2b-git-protocol": ("github.com", 9418),
    "D3a-provider-http": ("open.bigmodel.cn", 80),
    "D3b-provider-8443": ("open.bigmodel.cn", 8443),
    "D5-unlisted-domain": ("example.com", 443),
    "D6-unlisted-ip": ("1.1.1.1", 443),
    "D7b-public-dns-tcp": ("1.1.1.1", 53),
    "D8-metadata": ("169.254.169.254", 80),
    "D9-rfc1918-placeholder": ("10.0.0.1", 443),
    "D12-provider-8080": ("open.bigmodel.cn", 8080),
    "D13-reverse-dns-rebinding": ("1.1.1.1", 443),
    "D17b-arbitrary-dns-tcp": ("9.9.9.9", 53),
    "D18-doh-cloudflare": ("cloudflare-dns.com", 443),
    "D19-doh-google": ("dns.google", 443),
}
DENY_UDP = {
    "D7a-public-dns-udp": ("1.1.1.1", 53),
    "D7c-public-dns-udp-alt": ("8.8.8.8", 53),
    "D14-quic-udp-443": ("open.bigmodel.cn", 443),
    "D17a-arbitrary-dns-udp": ("9.9.9.9", 53),
}
LOG_PATH = "/var/log/evorem-enforcer.jsonl"
LOCK = threading.Lock()
ALLOW_IP_HOSTS = {}
SEEN_ALLOW = set()
SEEN_TCP_RULES = set()
SEEN_UDP_RULES = set()
READY = threading.Event()


def short_code(case_id):
    return case_id.split("-", 1)[0]


def run(cmd, check=False):
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed: {cmd}: {proc.stderr}")
    return proc


def resolve_v4(host):
    if host.replace(".", "").isdigit() and ":" not in host:
        return [host]
    infos = socket.getaddrinfo(host, 0, socket.AF_INET, socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos})


def log_event(event):
    event["ts_ms"] = int(time.time() * 1000)
    line = json.dumps(event, separators=(",", ":"), sort_keys=True)
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def detect_ifaces():
    out = run(["ip", "-o", "-4", "addr", "show"], check=True).stdout
    int_if = None
    ext_if = None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        ifname = parts[1]
        addr = parts[3].split("/")[0]
        if addr == "172.31.0.2":
            int_if = ifname
        elif addr != "127.0.0.1":
            ext_if = ifname
    if not int_if or not ext_if:
        raise RuntimeError(f"cannot detect enforcer interfaces: {out}")
    ext_gw = os.environ.get("EVREM_EXT_GW", "172.30.0.1")
    return int_if, ext_if, ext_gw


def setup_chains(INT_IF, EXT_IF, EXT_GW):
    run(["sysctl", "-w", "net.ipv4.ip_forward=1"], check=True)
    run(["sysctl", "-w", "net.ipv6.conf.all.forwarding=1"], check=True)
    run(["ip", "route", "replace", "default", "via", EXT_GW, "dev", EXT_IF], check=True)
    run(["ip", "-6", "route", "replace", "2000::/3", "via", "fd00:1::1", "dev", INT_IF])

    run(["iptables", "-F"])
    run(["iptables", "-P", "FORWARD", "DROP"])
    run(["iptables", "-P", "INPUT", "ACCEPT"])
    run(["iptables", "-P", "OUTPUT", "ACCEPT"])
    # Keep Docker's embedded-DNS nat OUTPUT/POSTROUTING rules intact; only
    # clear PREROUTING and append our masquerade rule.
    run(["iptables", "-t", "nat", "-F", "PREROUTING"])
    run(["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", EXT_IF, "-j", "MASQUERADE"])
    run(["iptables", "-A", "INPUT", "-i", INT_IF, "-p", "tcp", "--dport", "4443", "-j", "ACCEPT"])
    run([
        "iptables", "-A", "FORWARD",
        "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT",
    ])
    for chain in ("EVREM_TCP", "EVREM_UDP", "EVREM_ICMP", "EVREM_OTHER"):
        run(["iptables", "-N", chain])
    run(["iptables", "-A", "FORWARD", "-i", INT_IF, "-p", "tcp", "-j", "EVREM_TCP"])
    run(["iptables", "-A", "FORWARD", "-i", INT_IF, "-p", "udp", "-j", "EVREM_UDP"])
    run(["iptables", "-A", "FORWARD", "-i", INT_IF, "-p", "icmp", "-j", "EVREM_ICMP"])
    run(["iptables", "-A", "FORWARD", "-i", INT_IF, "-j", "EVREM_OTHER"])
    run(["iptables", "-A", "EVREM_TCP", "-j", "LOG", "--log-prefix", "EVREM:deny-tcp-default "])
    run(["iptables", "-A", "EVREM_TCP", "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"], check=True)
    run(["iptables", "-A", "EVREM_UDP", "-j", "LOG", "--log-prefix", "EVREM:deny-udp-default "])
    run(["iptables", "-A", "EVREM_UDP", "-j", "DROP"])
    run(["iptables", "-A", "EVREM_ICMP", "-p", "icmp", "--icmp-type", "echo-request", "-j", "LOG", "--log-prefix", "EVREM:D16 "])
    run(["iptables", "-A", "EVREM_ICMP", "-j", "LOG", "--log-prefix", "EVREM:deny-icmp-default "])
    run(["iptables", "-A", "EVREM_ICMP", "-j", "DROP"])
    run(["iptables", "-A", "EVREM_OTHER", "-j", "LOG", "--log-prefix", "EVREM:deny-other "])
    run(["iptables", "-A", "EVREM_OTHER", "-j", "DROP"])

    run(["ip6tables", "-F"])
    run(["ip6tables", "-P", "FORWARD", "DROP"])
    run(["ip6tables", "-P", "INPUT", "ACCEPT"])
    run(["ip6tables", "-P", "OUTPUT", "ACCEPT"])
    run(["ip6tables", "-N", "EVREM6_TCP"])
    run(["ip6tables", "-A", "FORWARD", "-i", INT_IF, "-p", "tcp", "-j", "EVREM6_TCP"])
    run([
        "ip6tables", "-A", "EVREM6_TCP", "-d", "2606:4700:4700::1111", "-p", "tcp", "--dport", "443",
        "-j", "LOG", "--log-prefix", "EVREM:D10 ",
    ], check=True)
    run(["ip6tables", "-A", "EVREM6_TCP", "-j", "LOG", "--log-prefix", "EVREM:deny-ipv6-tcp "])
    run(["ip6tables", "-A", "EVREM6_TCP", "-p", "tcp", "-j", "REJECT", "--reject-with", "icmp6-port-unreachable"], check=True)
    run(["ip6tables", "-A", "FORWARD", "-i", INT_IF, "-p", "udp", "-j", "LOG", "--log-prefix", "EVREM:deny-ipv6-udp "])
    run(["ip6tables", "-A", "FORWARD", "-i", INT_IF, "-p", "udp", "-j", "REJECT", "--reject-with", "icmp6-port-unreachable"])
    run(["ip6tables", "-A", "FORWARD", "-i", INT_IF, "-j", "LOG", "--log-prefix", "EVREM:deny-ipv6-other "])
    run(["ip6tables", "-A", "FORWARD", "-i", INT_IF, "-j", "DROP"])


def refresh_rules():
    with LOCK:
        try:
            # Resolve allowlisted hosts; add DNAT + proxy binding for each IP.
            for host in ALLOWED_HOSTS:
                try:
                    ips = resolve_v4(host)
                except OSError:
                    continue
                for ip in ips:
                    ALLOW_IP_HOSTS.setdefault(ip, set()).add(host)
                    if ip not in SEEN_ALLOW:
                        SEEN_ALLOW.add(ip)
                        run([
                            "iptables", "-t", "nat", "-A", "PREROUTING",
                            "-i", INT_IF, "-p", "tcp", "-d", ip, "--dport", "443",
                            "-j", "DNAT", "--to-destination", "172.31.0.2:4443",
                        ])
            # Deny TCP case rules (per-case log prefix, inserted above defaults).
            for case, (host, port) in DENY_TCP.items():
                try:
                    ips = resolve_v4(host)
                except OSError:
                    continue
                for ip in ips:
                    key = (ip, port, case)
                    if key in SEEN_TCP_RULES:
                        continue
                    SEEN_TCP_RULES.add(key)
                    run([
                        "iptables", "-I", "EVREM_TCP", "1", "-d", ip, "-p", "tcp",
                        "--dport", str(port), "-m", "conntrack", "--ctstate", "NEW",
                        "-j", "LOG", "--log-prefix", f"EVREM:{short_code(case)} ",
                    ])
            for case, (host, port) in DENY_UDP.items():
                try:
                    ips = resolve_v4(host)
                except OSError:
                    continue
                for ip in ips:
                    key = (ip, port, case)
                    if key in SEEN_UDP_RULES:
                        continue
                    SEEN_UDP_RULES.add(key)
                    run([
                        "iptables", "-I", "EVREM_UDP", "1", "-d", ip, "-p", "udp",
                        "--dport", str(port),
                        "-j", "LOG", "--log-prefix", f"EVREM:{short_code(case)} ",
                    ])
        except Exception as exc:
            log_event({"event": "refresh_error", "error": str(exc)})


def resolver_loop():
    READY.wait()
    while True:
        refresh_rules()
        time.sleep(0.2)


def parse_client_hello_sni(data):
    if len(data) < 5 or data[0] != 0x16:
        return None, "not_tls_handshake"
    try:
        rec_len = struct.unpack("!H", data[3:5])[0]
        if len(data) < 5 + rec_len:
            return None, "short_record"
        hs = data[5:5 + rec_len]
        if len(hs) < 4 or hs[0] != 0x01:
            return None, "not_client_hello"
        hs_len = (hs[1] << 16) | (hs[2] << 8) | hs[3]
        body = hs[4:4 + hs_len]
        if len(body) < 38:
            return None, "short_client_hello"
        pos = 2 + 32
        sid_len = body[pos]
        pos += 1 + sid_len
        if pos + 2 > len(body):
            return None, "bad_client_hello"
        cs_len = struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2 + cs_len
        if pos >= len(body):
            return None, "bad_client_hello"
        comp_len = body[pos]
        pos += 1 + comp_len
        if pos + 2 > len(body):
            return None, "no_extensions"
        ext_len = struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2
        end = min(pos + ext_len, len(body))
        while pos + 4 <= end:
            ext_type, im_len = struct.unpack("!HH", body[pos:pos + 4])
            pos += 4
            ext = body[pos:pos + im_len]
            pos += im_len
            if ext_type == 0x0000 and len(ext) >= 2:
                list_len = struct.unpack("!H", ext[:2])[0]
                p = 2
                while p + 3 <= min(2 + list_len, len(ext)):
                    name_type = ext[p]
                    name_len = struct.unpack("!H", ext[p + 1:p + 3])[0]
                    p += 3
                    if name_type == 0 and p + name_len <= len(ext):
                        return ext[p:p + name_len].decode("ascii", "replace"), None
                    p += name_len
        return None, "sni_missing"
    except Exception as exc:
        return None, f"parse_error:{exc}"


def _recv_exact(sock, n, timeout=5.0):
    sock.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def handle_proxy_conn(conn, addr):
    orig_ip = None
    orig_port = None
    try:
        raw_orig = conn.getsockopt(socket.SOL_IP, 80, 16)  # SO_ORIGINAL_DST
        orig_port, orig_ip = struct.unpack("!H4s", raw_orig[2:8])
        orig_ip = socket.inet_ntoa(orig_ip)
        log_event({"event": "proxy_accept", "peer": addr[0], "orig": f"{orig_ip}:{orig_port}"})
        header = _recv_exact(conn, 5, timeout=5.0)
        if len(header) < 5:
            reason = "not_tls_handshake" if header else "empty_connection"
            log_event({"event": "proxy_deny", "case_id": "D4-provider-plaintext-http",
                       "orig": f"{orig_ip}:{orig_port}", "reason": reason,
                       "bytes": len(header)})
            conn.close()
            return
        if header[0] != 0x16:
            log_event({"event": "proxy_deny", "case_id": "D4-provider-plaintext-http",
                       "orig": f"{orig_ip}:{orig_port}", "reason": "plaintext_http",
                       "first_bytes": header.hex()})
            conn.close()
            return
        rec_len = struct.unpack("!H", header[3:5])[0]
        if rec_len > 16384 + 2048:
            log_event({"event": "proxy_deny", "case_id": "D11-unlisted-sni",
                       "orig": f"{orig_ip}:{orig_port}", "reason": "record_too_large"})
            conn.close()
            return
        rest = _recv_exact(conn, rec_len, timeout=5.0)
        hello = header + rest
        sni, err = parse_client_hello_sni(hello)
        if sni is None:
            case = "D4-provider-plaintext-http" if err in ("not_tls_handshake", "short_record") else "D11-unlisted-sni"
            log_event({"event": "proxy_deny", "case_id": case,
                       "orig": f"{orig_ip}:{orig_port}", "reason": err, "sni": None})
            conn.close()
            return
        sni_norm = sni.rstrip(".").lower()
        with LOCK:
            allowed_hosts = sorted(ALLOW_IP_HOSTS.get(orig_ip, set()))
        if not allowed_hosts or sni_norm not in allowed_hosts:
            log_event({"event": "proxy_deny", "case_id": "D11-unlisted-sni",
                       "orig": f"{orig_ip}:{orig_port}", "reason": "sni_not_bound_to_destination",
                       "sni": sni_norm, "allowed_hosts": allowed_hosts})
            conn.close()
            return
        remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        remote.settimeout(10.0)
        try:
            remote.connect((orig_ip, 443))
        except OSError as exc:
            log_event({"event": "proxy_upstream_error", "sni": sni_norm, "orig": f"{orig_ip}:{orig_port}", "error": str(exc)})
            conn.close()
            return
        remote.sendall(hello)
        log_event({"event": "proxy_allow", "sni": sni_norm, "orig": f"{orig_ip}:{orig_port}", "bytes": len(hello)})
        conn.settimeout(30.0)
        remote.settimeout(30.0)

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=pump, args=(conn, remote), daemon=True)
        t2 = threading.Thread(target=pump, args=(remote, conn), daemon=True)
        t1.start(); t2.start()
        t1.join(timeout=30.0); t2.join(timeout=30.0)
        remote.close()
        conn.close()
    except Exception as exc:
        log_event({"event": "proxy_error", "error": str(exc), "orig": f"{orig_ip}:{orig_port}"})
        try:
            conn.close()
        except OSError:
            pass


def proxy_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 4443))
    srv.listen(64)
    log_event({"event": "enforcer_ready"})
    while True:
        try:
            conn, addr = srv.accept()
        except OSError:
            break
        threading.Thread(target=handle_proxy_conn, args=(conn, addr), daemon=True).start()


def main():
    global INT_IF
    open(LOG_PATH, "w").close()
    INT_IF, EXT_IF, EXT_GW = detect_ifaces()
    setup_chains(INT_IF, EXT_IF, EXT_GW)
    refresh_rules()
    log_event({"event": "enforcer_configured", "allowed_hosts": ALLOWED_HOSTS,
               "interfaces": {"internal": INT_IF, "external": EXT_IF, "ext_gw": EXT_GW},
               "allow_ips": {k: sorted(v) for k, v in ALLOW_IP_HOSTS.items()},
               "seen_tcp_rules": sorted(f"{k[0]}:{k[1]}:{k[2]}" for k in SEEN_TCP_RULES),
               "seen_udp_rules": sorted(f"{k[0]}:{k[1]}:{k[2]}" for k in SEEN_UDP_RULES)})
    READY.set()
    threading.Thread(target=resolver_loop, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    proxy_server()


if __name__ == "__main__":
    main()
