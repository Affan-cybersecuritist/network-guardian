"""Attack lab: generate labelled attacks with scapy, run them through the real
pcap -> features -> model pipeline, and write the measured detection matrix.

    python lab/attack_lab.py            # writes docs/DETECTION_MATRIX.md

Every scenario is seeded, mixed into benign background traffic, and labelled by
attacker IP, so the numbers are reproducible. Scenarios marked "evasion" are
tuned to dodge the model's time windows -- expect low scores there; that is the point.
"""
import os
import random
import sys
import tempfile

from scapy.all import IP, TCP, wrpcap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "backend"))
sys.path.insert(0, os.path.join(ROOT, "notebooks"))
import main as ng  # noqa: E402  (loads the model once)
from pcap_to_features import compute_features, extract_connections  # noqa: E402

VICTIM, ATTACKER = "192.0.2.50", "203.0.113.66"
BEACONER, HEALTHCHECK = "10.0.0.77", "10.0.0.99"  # outside the 10.0.0.5-9 benign client range so labels stay clean


class Cap:
    def __init__(self):
        self.pkts = []

    def hs(self, src, dst, sport, dport, t, n=4, size=400):
        """Completed connection with data, then FIN."""
        seq, ack = 1001, 2001
        for flags, a, b, s, k, dt in (("S", src, dst, 1000, 0, 0), ("SA", dst, src, 2000, 1001, .01), ("A", src, dst, 1001, 2001, .02)):
            sp, dp = (sport, dport) if a == src else (dport, sport)
            p = IP(src=a, dst=b) / TCP(sport=sp, dport=dp, flags=flags, seq=s, ack=k); p.time = t + dt; self.pkts.append(p)
        t += .03
        for _ in range(n):
            d = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=seq, ack=ack) / ("X" * size); d.time = t
            r = IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="A", seq=ack, ack=seq + size) / ("Y" * (size // 2)); r.time = t + .05
            self.pkts += [d, r]; seq += size; ack += size // 2; t += .1
        f = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="FA", seq=seq, ack=ack); f.time = t
        self.pkts.append(f)
        return t + .02

    def syn(self, src, dst, sport, dport, t):
        p = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=1000); p.time = t; self.pkts.append(p)

    def fail_login(self, src, dst, sport, dport, t):
        self.hs(src, dst, sport, dport, t, n=0)
        self.pkts.pop()  # drop the FIN, end with a reset like a rejected password
        r = IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="RA", seq=2001, ack=1001); r.time = t + .15
        self.pkts.append(r)

    def save(self):
        path = os.path.join(tempfile.gettempdir(), f"ng_lab_{random.getrandbits(32):08x}.pcap")
        self.pkts.sort(key=lambda p: p.time)
        wrpcap(path, self.pkts)
        return path


def benign(cap, rng, t0=1000.0, sessions=None):
    t = t0
    # dst_host_* features need ~100 prior connections of context, so background must be long
    for i in range(sessions or rng.randint(150, 200)):
        host, port = rng.choice([("93.184.216.34", 443), ("192.0.2.10", 80), ("198.51.100.7", 443), ("192.0.2.25", 8080)])
        t = cap.hs(f"10.0.0.{rng.randint(5, 9)}", host, 20000 + i, port, t, n=rng.randint(2, 6), size=rng.choice([200, 400, 800])) + rng.uniform(.2, 1.5)
    for i in range(10):  # a mail client polling roughly every minute, with human-ish variety
        cap.hs("10.0.0.8", "198.51.100.99", 31000 + i, 993, t0 + 5 + i * 60 * rng.uniform(.6, 1.4), n=rng.randint(1, 6), size=rng.choice([150, 600, 1500, 3000]))
    return t


def port_scan_fast(cap, rng, t):
    for i, port in enumerate(rng.sample(range(1, 1024), 60)): cap.syn(ATTACKER, VICTIM, 55000, port, t + i * .01)

def port_scan_slow(cap, rng, t):          # evasion: one probe every ~4s
    for i, port in enumerate(rng.sample(range(1, 1024), 25)): cap.syn(ATTACKER, VICTIM, 55000 + i, port, t + i * 4)

def syn_flood(cap, rng, t):
    for i in range(80): cap.syn(f"198.51.100.{i % 20 + 100}", VICTIM, 60000 + i, 80, t + i * .005)

def ssh_bruteforce(cap, rng, t):
    for i in range(20): cap.fail_login(ATTACKER, VICTIM, 50000 + i, 22, t + i * 2.2)

def ssh_bruteforce_slow(cap, rng, t):     # evasion: one guess every 15s, outside the 60s window
    for i in range(12): cap.fail_login(ATTACKER, VICTIM, 50000 + i, 22, t + i * 15)

def c2_beacon(cap, rng, t):               # evasion: tiny, regular, fully normal-looking connections
    for i in range(15): cap.hs(BEACONER, ATTACKER, 52000 + i, 443, t + i * 30, n=1, size=64)

def c2_beacon_jitter(cap, rng, t):        # 30s +/-25% timing, +/-20% size, like real implants
    at = t
    for i in range(15):
        cap.hs(BEACONER, ATTACKER, 52000 + i, 443, at, n=1, size=int(64 * rng.uniform(.8, 1.2)))
        at += 30 * rng.uniform(.75, 1.25)

def health_check(cap, rng, t):            # benign look-alike: fixed-size monitor ping, same shape as a beacon
    for i in range(15): cap.hs(HEALTHCHECK, "192.0.2.200", 53000 + i, 443, t + i * 30, n=1, size=64)

SCENARIOS = [  # name, builder, attacker ip, is_evasion
    ("Port scan (fast)", port_scan_fast, ATTACKER, False),
    ("SYN flood", syn_flood, None, False),
    ("SSH brute force (2s apart)", ssh_bruteforce, ATTACKER, False),
    ("Port scan (slow, 1 probe/4s)", port_scan_slow, ATTACKER, True),
    ("SSH brute force (slow, 1 guess/15s)", ssh_bruteforce_slow, ATTACKER, True),
    ("C2 beacon (exact 30s, fixed size)", c2_beacon, BEACONER, True),
    ("C2 beacon (jittered timing and size)", c2_beacon_jitter, BEACONER, True),
    ("Benign fixed-size health check (known false positive)", health_check, HEALTHCHECK, "benign"),
]


def score(path):
    rows = compute_features(extract_connections(path))
    if not rows:
        return []
    import pandas as pd
    df = pd.DataFrame(rows)
    meta = df[["_src_ip", "_dst_ip", "_dst_port"]].to_dict("records")
    res = ng.score_rows(df.drop(columns=["_src_ip", "_dst_ip", "_dst_port", "_conn_key"]))
    for r, m in zip(res, meta):
        r["src_ip"], r["dst_ip"] = m["_src_ip"], m["_dst_ip"]
    return res


def run(seeds=8):
    out = {}
    fp = tot = 0
    for s in range(seeds):
        cap = Cap(); benign(cap, random.Random(s))
        res = score(cap.save()); fp += sum(r["flagged"] for r in res); tot += len(res)
    out["benign"] = (fp, tot)
    for name, fn, who, evasion in SCENARIOS:
        flagged = total = campaigns = 0
        for s in range(seeds):
            rng = random.Random(1000 + s); cap = Cap(); t = benign(cap, rng)
            fn(cap, rng, t + 1)
            res = score(cap.save())
            # SYN flood has many spoofed sources, so match on victim instead of source.
            mal = [r for r in res if (r["dst_ip"] == VICTIM if who is None else r["src_ip"] == who)]
            flagged += sum(r["flagged"] for r in mal); total += len(mal); campaigns += any(r["flagged"] for r in mal)
        out[name] = (flagged, total, campaigns, seeds, evasion)
    return out


def to_markdown(o, seeds):
    fp, tot = o["benign"]
    L = ["# Measured detection matrix", "",
         f"Generated by `lab/attack_lab.py`: {seeds} seeded runs per scenario, attack traffic mixed into benign background, scored by the same pipeline `/analyze-pcap` uses. "
         "Synthetic scapy traffic, not a real network, so read this as 'does the pipeline notice these shapes', not as a production accuracy figure.", "",
         f"**False positives on benign-only traffic:** {fp}/{tot} connections ({fp / max(tot, 1):.1%}).", "",
         "| Scenario | Connections flagged | Campaign caught in | Type |", "|---|---|---|---|"]
    for k, v in o.items():
        if k == "benign": continue
        f, t, c, n, ev = v
        L.append(f"| {k} | {f}/{t} ({f / max(t, 1):.0%}) | {c}/{n} runs | {ev if isinstance(ev, str) else 'evasion' if ev else 'baseline'} |")
    L += ["", "Evasion rows try to stay inside the 2-second / 60-second windows the per-connection model uses. Slow scans and slow brute force are still caught because each probe is individually a failed connection.",
          "Beacons are caught by a separate per-host timing check (`compute_beacon_scores`): at least 8 connections to one host:port whose gaps and sizes both vary by under 30%. "
          "The price is the last row: anything just as regular and fixed-size (monitoring pings, NTP) looks identical to a beacon. The mail poller in the benign background varies in timing and size, so it passes."]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    o = run()
    md = to_markdown(o, 8)
    with open(os.path.join(ROOT, "docs", "DETECTION_MATRIX.md"), "w", encoding="utf-8") as f:
        f.write(md)
    print(md)
