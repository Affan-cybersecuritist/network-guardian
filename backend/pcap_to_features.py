"""
pcap_to_features.py
--------------------
Converts raw captured packets into the NSL-KDD-style feature schema our
model expects, so the model can score REAL traffic instead of only the
static CSV test set.

IMPORTANT / HONEST LIMITATION:
NSL-KDD's 41 features fall into two groups:

  1. "Flow" features (protocol, bytes, duration, connection counts, error
     rates) -- these ARE genuinely computable from packet captures alone,
     and this script computes them for real from the pcap.

  2. "Content/host" features (num_failed_logins, root_shell, num_compromised,
     hot, num_shells, num_file_creations, num_access_files, num_outbound_cmds,
     is_host_login, is_guest_login, su_attempted, num_root, urgent, land,
     wrong_fragment) -- these normally require deep packet PAYLOAD inspection and
     host-level audit logs. The original 1998 DARPA/KDD dataset builders had a
     fully instrumented lab environment to capture these. We now use lightweight
     payload inspection (grep-level patterns) to recover num_failed_logins for
     plaintext FTP (port 21) connections by detecting RFC 959 response codes
     (530 Not logged in, etc.). Most other content/host features remain zeroed
     as they require access logs or elevated host instrumentation unavailable
     from packet captures alone.

Connections are grouped by 5-tuple (src_ip, dst_ip, src_port, dst_port, proto)
and aggregate "traffic" features (count, srv_count, error rates, etc.) are
computed using a 2-second sliding time window per host/service, mirroring
the original KDD feature-construction methodology.

ENGINEERED FEATURE -- auth_bruteforce_score:
A behavioral feature added on top of the standard 41 NSL-KDD columns to catch
password-guessing/brute-force attacks (e.g. guess_passwd) that the pure
flow-based model misses. These attacks throttle to 1-2 connections per 2s,
which hides them from "count"/"srv_count" -- but the SAME source IP repeatedly
hitting the SAME auth-service port (ftp/ssh/telnet) over a longer (60s) window
is a strong signal. See compute_auth_bruteforce_scores() below. The model was
retrained with a matching (proxied, since NSL-KDD has no raw src_ip/timestamp)
column so it can actually use this signal -- see notebooks/data_prep.py.
"""
import sys
import os
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP, UDP, ICMP, Raw

TIME_WINDOW = 2.0  # seconds, per original KDD "same host" window

# --- Auth brute-force behavioral feature ---
# Password-guessing tools (hydra, medusa, etc.) open a NEW connection (new src
# port) per attempt, so the 2-second "same host" window above misses them --
# a throttled attacker never has more than 1-2 connections open at once. What
# DOES give them away is the same source IP repeatedly hitting the same
# auth-service port over a longer horizon. We track that separately here,
# keyed by (src_ip, dst_ip, dst_port) rather than the full 5-tuple, so it
# survives the attacker rotating source ports.
AUTH_PORTS = {21: "ftp", 22: "ssh", 23: "telnet"}
AUTH_WINDOW = 60.0  # seconds

# FTP auth failure indicators (RFC 959 response codes)
FTP_AUTH_FAIL_PATTERNS = [
    b"530",  # 530 Not logged in
    b"550",  # 550 Permission denied
    b"421",  # 421 Service not available (temporary failure)
    b"Login incorrect",
    b"Invalid user",
]


def extract_ftp_failed_logins(conn_packets):
    """
    Lightweight payload inspection for FTP connections: count server responses
    with 530 (Not logged in) or similar auth-failure codes. Returns count.
    Intended for plaintext FTP on port 21 only.
    """
    if not conn_packets:
        return 0

    failed_count = 0
    for pkt in conn_packets:
        if Raw not in pkt:
            continue
        payload = bytes(pkt[Raw].load)
        for pattern in FTP_AUTH_FAIL_PATTERNS:
            if pattern in payload:
                failed_count += 1
                break  # count each packet only once
    return failed_count


def extract_http_auth_failures(conn_packets):
    """
    Detect HTTP authentication failures (401/403 responses).
    Returns count of failed auth attempts.
    """
    if not conn_packets:
        return 0

    failure_count = 0
    for pkt in conn_packets:
        if Raw not in pkt:
            continue
        payload = bytes(pkt[Raw].load)
        # HTTP 401 Unauthorized or 403 Forbidden
        if b"401" in payload or b"403" in payload:
            failure_count += 1
    return failure_count


def extract_dns_queries(conn_packets):
    """
    Extract DNS queries for exfiltration and suspicious domain detection.
    Returns list of domains queried.
    """
    if not conn_packets:
        return []

    domains = []
    for pkt in conn_packets:
        if Raw not in pkt:
            continue
        payload = bytes(pkt[Raw].load)
        # Simple DNS query detection (domain names in payload)
        # Real DNS parsing would use dnspython library
        try:
            # Extract printable strings that look like domains
            text = payload.decode('utf-8', errors='ignore')
            words = text.split()
            for word in words:
                if '.' in word and len(word) > 4 and len(word) < 255:
                    # Rough domain pattern
                    if all(c.isalnum() or c in '.-' for c in word):
                        domains.append(word)
        except:
            pass
    return domains


def detect_suspicious_dns(domains):
    """
    Detect suspicious DNS query patterns.
    Returns risk score and reason.
    """
    if not domains:
        return 0, None

    # High query rate = possible DNS exfiltration
    if len(domains) > 50:
        return 30, "Unusually high DNS query rate (possible exfiltration)"

    # Known DGA indicators (simplified)
    dga_patterns = [
        'rand', 'temp', 'xyz', 'tk', 'ml', 'ga',  # common DGA TLDs
        'generated', 'random', 'malware'
    ]

    for domain in domains:
        for pattern in dga_patterns:
            if pattern in domain.lower():
                return 40, f"Suspected DGA domain: {domain}"

    return 0, None


def extract_connections(pcap_path):
    """Group packets into connections by 5-tuple, return raw per-connection stats."""
    packets = rdpcap(pcap_path)
    return extract_connections_from_packets(packets)


def extract_connections_from_packets(packets):
    """Same as extract_connections() but takes an in-memory list of scapy packets
    (e.g. from a live AsyncSniffer buffer) instead of reading a .pcap file."""
    conns = defaultdict(lambda: {
        "packets": [], "start_time": None, "end_time": None,
        "src_bytes": 0, "dst_bytes": 0, "flags_seen": set(),
        "protocol": None, "dst_ip": None, "dst_port": None, "src_ip": None,
    })

    for pkt in packets:
        if IP not in pkt:
            continue
        ip = pkt[IP]
        if TCP in pkt:
            proto = "tcp"
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
            flags = str(pkt[TCP].flags)
        elif UDP in pkt:
            proto = "udp"
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
            flags = ""
        elif ICMP in pkt:
            proto = "icmp"
            sport, dport = 0, 0
            flags = ""
        else:
            continue

        # Canonical key: always order by (lower_ip, higher_ip) won't work for
        # directionality, so key by the INITIATOR's tuple. We treat the first-seen
        # direction as "forward" (src_bytes) and replies as "backward" (dst_bytes).
        fwd_key = (ip.src, ip.dst, sport, dport, proto)
        bwd_key = (ip.dst, ip.src, dport, sport, proto)

        if fwd_key in conns and conns[fwd_key]["packets"]:
            key, is_forward = fwd_key, True
        elif bwd_key in conns and conns[bwd_key]["packets"]:
            key, is_forward = bwd_key, False
        else:
            key, is_forward = fwd_key, True

        c = conns[key]
        c["packets"].append(pkt)
        t = float(pkt.time)
        c["start_time"] = t if c["start_time"] is None else min(c["start_time"], t)
        c["end_time"] = t if c["end_time"] is None else max(c["end_time"], t)
        c["protocol"] = proto
        c["src_ip"], c["dst_ip"], c["dst_port"] = key[0], key[1], key[3]

        pkt_len = len(pkt)
        if is_forward:
            c["src_bytes"] += pkt_len
        else:
            c["dst_bytes"] += pkt_len
        if flags:
            c["flags_seen"].add(flags)

    return conns


def infer_flag(flags_seen):
    """Approximate NSL-KDD's connection status flag from observed TCP flags."""
    has = lambda f: any(f in fs for fs in flags_seen)
    if has("S") and has("SA") and has("F"):
        return "SF"          # normal completion
    if has("S") and not has("SA"):
        return "S0"          # connection attempt, no reply (scan/flood signature)
    if has("R"):
        return "REJ"         # rejected
    if has("S") and has("SA") and not has("F"):
        return "S1"          # established, not yet closed
    return "OTH"


def infer_service(dst_port):
    """Rough port -> service name mapping (subset covering common NSL-KDD services)."""
    mapping = {80: "http", 443: "http", 21: "ftp", 22: "ssh", 23: "telnet",
               25: "smtp", 53: "domain_u", 110: "pop_3"}
    return mapping.get(dst_port, "private")


def compute_auth_bruteforce_scores(conns):
    """
    For every connection whose dst_port is an auth-service port, count how many
    OTHER connections from the same src_ip to the same (dst_ip, dst_port) started
    within the preceding AUTH_WINDOW seconds. Returns {conn_key: score}.
    """
    auth_attempts = [
        (c["src_ip"], c["dst_ip"], c["dst_port"], c["start_time"], key)
        for key, c in conns.items()
        if c["dst_port"] in AUTH_PORTS
    ]

    scores = {}
    for src_ip, dst_ip, dst_port, t0, key in auth_attempts:
        window_hits = [
            1 for (s, d, p, t, _) in auth_attempts
            if s == src_ip and d == dst_ip and p == dst_port and t0 - AUTH_WINDOW <= t <= t0
        ]
        scores[key] = len(window_hits)
    return scores


HOST_WINDOW = 100  # NSL-KDD dst_host_* features look at the last 100 connections to the same host


BEACON_MIN_CONNS = 8       # fewer repeats than this is not a pattern
BEACON_MIN_INTERVAL = 2.0  # faster than this is a burst (scan/flood), handled by the other detectors
BEACON_MAX_CV = 0.3        # std/mean of the gaps AND of connection sizes; real C2 jitters ~10-25%


def _cv(xs):
    m = sum(xs) / len(xs)
    return (sum((x - m) ** 2 for x in xs) / len(xs)) ** 0.5 / m if m > 0 else float("inf")


def compute_beacon_scores(conns):
    """Flag hosts that call the same destination on a clock with a fixed-size exchange.

    Each connection looks normal on its own, so this is a per-(src, dst, port) series check:
    >= BEACON_MIN_CONNS connections whose start-time gaps AND byte totals both have low
    coefficient of variation. Returns {conn_key: n_connections} for connections in a beaconing
    series. Known false positives: NTP, health checks and fixed-size pollers, which behave the same.
    Live capture only keeps ~65s of packets, so slow beacons need a pcap or a longer buffer.
    """
    groups = {}
    for key, c in conns.items():
        if c["dst_port"] in AUTH_PORTS:  # regular login attempts are brute force, reported by that detector
            continue
        groups.setdefault((c["src_ip"], c["dst_ip"], c["dst_port"], key[4]), []).append((c["start_time"], c["src_bytes"] + c["dst_bytes"], key))
    scores = {}
    for series in groups.values():
        if len(series) < BEACON_MIN_CONNS:
            continue
        series.sort()
        gaps = [b[0] - a[0] for a, b in zip(series, series[1:])]
        if sum(gaps) / len(gaps) >= BEACON_MIN_INTERVAL and _cv(gaps) <= BEACON_MAX_CV and _cv([x[1] for x in series]) <= BEACON_MAX_CV:
            scores.update({k: len(series) for _, _, k in series})
    return scores


def compute_features(conns):
    """Turn grouped connections into feature rows, with 2-second-window traffic stats."""
    # Sort connections by start time so we can compute "last 2 seconds" windows
    items = sorted(conns.items(), key=lambda kv: kv[1]["start_time"])
    auth_scores = compute_auth_bruteforce_scores(conns)
    beacon_scores = compute_beacon_scores(conns)

    rows = []
    per_host = {}  # dst_ip -> earlier connections to it, for NSL-KDD's "last 100 to this host" features
    for key, c in items:  # tag first: dst_host_* looks back at earlier connections' src ports
        c["src_port"] = key[2]
    for i, (key, c) in enumerate(items):
        src_ip, dst_ip, sport, dport, proto = key
        t0 = c["start_time"]
        hist = per_host.setdefault(dst_ip, [])[-HOST_WINDOW:]
        hist_srv = [oc for oc in hist if oc["dst_port"] == dport]
        n_h, n_s = len(hist), len(hist_srv)
        def _rate(lst, pred):
            return sum(1 for oc in lst if pred(oc)) / len(lst) if lst else 0.0
        is_s = lambda oc: infer_flag(oc["flags_seen"]) in ("S0", "REJ")
        is_r = lambda oc: infer_flag(oc["flags_seen"]) == "REJ"

        # Traffic features: look at connections in the preceding 2-second window
        window = [oc for _, oc in items if t0 - TIME_WINDOW <= oc["start_time"] <= t0]

        same_host = [oc for oc in window if oc["dst_ip"] == dst_ip]
        same_host_srv = [oc for oc in same_host if oc["dst_port"] == dport]

        def error_rate(conn_list):
            if not conn_list:
                return 0.0
            errored = sum(1 for oc in conn_list if infer_flag(oc["flags_seen"]) in ("S0", "REJ"))
            return errored / len(conn_list)

        count = len(same_host)
        srv_count = len(same_host_srv)
        serror_rate = error_rate(same_host)
        rerror_rate = sum(1 for oc in same_host if infer_flag(oc["flags_seen"]) == "REJ") / max(count, 1)
        same_srv_rate = srv_count / max(count, 1)
        diff_srv_rate = 1 - same_srv_rate
        same_port_srv = [oc for oc in window if oc["dst_port"] == dport]
        srv_diff_host_rate = _rate(same_port_srv, lambda oc: oc["dst_ip"] != dst_ip)

        # Lightweight payload inspection for auth failures
        ftp_failed_logins = 0
        http_failed_logins = 0
        dns_queries = []

        if dport == 21 and proto == "tcp":  # FTP uses port 21, TCP only
            ftp_failed_logins = extract_ftp_failed_logins(c["packets"])

        if dport == 80 and proto == "tcp":  # HTTP uses port 80, TCP only
            http_failed_logins = extract_http_auth_failures(c["packets"])

        if dport == 53 and proto == "udp":  # DNS uses port 53, UDP
            dns_queries = extract_dns_queries(c["packets"])

        # Total failed logins (FTP + HTTP)
        total_failed_logins = ftp_failed_logins + http_failed_logins

        row = {
            "duration": round(c["end_time"] - c["start_time"], 4),
            "protocol_type": proto,
            "service": infer_service(dport),
            "flag": infer_flag(c["flags_seen"]),
            "src_bytes": c["src_bytes"],
            "dst_bytes": c["dst_bytes"],
            "count": count,
            "srv_count": srv_count,
            "same_srv_rate": round(same_srv_rate, 3),
            "diff_srv_rate": round(diff_srv_rate, 3),
            "serror_rate": round(serror_rate, 3),
            "srv_serror_rate": round(serror_rate, 3),
            "rerror_rate": round(rerror_rate, 3),
            "srv_rerror_rate": round(rerror_rate, 3),
            "dst_host_count": n_h,
            "dst_host_srv_count": n_s,
            "dst_host_same_srv_rate": round(n_s / n_h, 3) if n_h else 0.0,
            "dst_host_diff_srv_rate": round(1 - n_s / n_h, 3) if n_h else 0.0,
            "dst_host_same_src_port_rate": round(_rate(hist, lambda oc: oc["src_port"] == sport), 3),
            # Left at 0: the NSL-KDD definition is ambiguous (same dst host => "different host" is vacuous),
            # and 0 is what ~all normal training rows hold. Calibration absorbs the rest.
            "dst_host_srv_diff_host_rate": 0.0,
            "dst_host_serror_rate": round(_rate(hist, is_s), 3),
            "dst_host_srv_serror_rate": round(_rate(hist_srv, is_s), 3),
            "dst_host_rerror_rate": round(_rate(hist, is_r), 3),
            "dst_host_srv_rerror_rate": round(_rate(hist_srv, is_r), 3),
            # --- content/host features: partially recovered via lightweight payload inspection ---
            "num_failed_logins": total_failed_logins, "root_shell": 0, "num_compromised": 0, "hot": 0,
            "num_shells": 0, "num_file_creations": 0, "num_access_files": 0,
            "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
            "su_attempted": 0, "num_root": 0, "urgent": 0, "land": 1 if src_ip == dst_ip else 0,
            "wrong_fragment": 0,
            # logged_in = an established session that exchanged data both ways; the closest
            # network-layer proxy (NSL-KDD scans/floods are ~always 0, normal traffic ~71%).
            "logged_in": 1 if (infer_flag(c["flags_seen"]) == "SF" and c["dst_bytes"] > 0) else 0,
            "srv_diff_host_rate": round(srv_diff_host_rate, 3),
            "auth_bruteforce_score": float(auth_scores.get(key, 0)),
            "beacon_score": float(beacon_scores.get(key, 0)),
            # metadata (not fed to model, useful for display)
            "_src_ip": src_ip, "_dst_ip": dst_ip, "_dst_port": dport, "_conn_key": key,
            "_http_failures": http_failed_logins,
            "_dns_queries": len(dns_queries),
            "_dns_domains": dns_queries[:5] if dns_queries else [],  # Top 5 domains
        }
        rows.append(row)
        per_host[dst_ip].append(c)
    return rows


if __name__ == "__main__":
    _default_pcap = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "test_traffic.pcap")
    pcap_path = sys.argv[1] if len(sys.argv) > 1 else _default_pcap
    conns = extract_connections(pcap_path)
    print(f"Extracted {len(conns)} connections from {pcap_path}")
    rows = compute_features(conns)
    print(f"Computed feature rows for {len(rows)} connections\n")

    for r in rows:
        markers = []
        if r["auth_bruteforce_score"] >= 5:
            markers.append(f"brute-force ({r['auth_bruteforce_score']:.0f} attempts/60s)")
        if r["num_failed_logins"] > 0:
            markers.append(f"FTP auth-fails ({r['num_failed_logins']})")
        if r["flag"] in ("S0", "REJ") or r["count"] > 20:
            markers.append("suspicious pattern")
        flagged_marker = f" <-- {', '.join(markers)}" if markers else ""
        print(f"{r['_src_ip']:>15} -> {r['_dst_ip']:<15}:{r['_dst_port']:<5} "
              f"proto={r['protocol_type']:<4} flag={r['flag']:<3} "
              f"count={r['count']:<4} srv_count={r['srv_count']:<4} "
              f"bytes={r['src_bytes']}/{r['dst_bytes']}{flagged_marker}")
