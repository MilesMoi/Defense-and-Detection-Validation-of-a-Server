"""Lab detector for COMP-324.

Reads two inputs, applies five rules, and writes one row per alert to a CSV:
  1. a network capture (a .pcapng read with tshark, or a CSV already made with tshark)
  2. forwarded Windows events exported as XML from VM3

Usage (run on VM3):
  python detector.py --pcap C:/lab/captures/run1.pcapng --events C:/lab/logs/events.xml --out C:/lab/results/alerts.csv
"""
import argparse
import csv
import datetime as dt
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict

# ---------- settings you may change ----------
TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
COLLECTOR_NAME = "VM3"          # VM3 logs in to VM1 to collect logs. Never alert on this.
COLLECTOR_IP = "10.10.10.30"
NORMAL_SOURCES = set()          # addresses that normally use the share (fill in after the normal-traffic run)
ADMIN_ACCOUNTS = {"administrator"}

SCAN_PORTS = 15                 # different ports from one source ...
SCAN_WINDOW = 10                # ... within this many seconds
FAIL_COUNT = 5                  # failed logons (4625) from one source ...
FAIL_WINDOW = 60                # ... within this many seconds
LATERAL_WINDOW = 10             # seconds after a network logon to look for admin share / remote process
CORRELATE_WINDOW = 5            # capture alert and log alert from the same source within this many seconds
REMOTE_PARENTS = {"wmiprvse.exe", "services.exe", "wsmprovhost.exe"}
ADMIN_SHARES = ("admin$", "c$")
# ---------------------------------------------

EV_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def parse_time(text):
    """Windows gives '2026-10-28T20:32:35.981000000Z'. Return seconds since 1970 (UTC)."""
    text = text.rstrip("Z")
    if "." in text:
        base, frac = text.split(".")
        text = base + "." + frac[:6]
        fmt = "%Y-%m-%dT%H:%M:%S.%f"
    else:
        fmt = "%Y-%m-%dT%H:%M:%S"
    return dt.datetime.strptime(text, fmt).replace(tzinfo=dt.timezone.utc).timestamp()


def iso(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# ---------- inputs ----------
def read_packets(path):
    """Return a list of packets: time, src, dst, dst port, SYN flag, ACK flag."""
    if path.lower().endswith(".csv"):
        with open(path, newline="", encoding="utf-8-sig") as f:
            lines = f.read().splitlines()
    else:
        cmd = [TSHARK, "-r", path, "-T", "fields",
               "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst",
               "-e", "tcp.dstport", "-e", "tcp.flags.syn", "-e", "tcp.flags.ack",
               "-E", "header=y", "-E", "separator=,"]
        out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
        if out.returncode != 0:
            sys.exit("tshark failed: " + out.stderr.strip())
        lines = out.stdout.splitlines()
    packets = []
    for row in csv.DictReader(lines):
        if not row.get("ip.src") or not row.get("ip.dst"):
            continue
        packets.append({
            "t": float(row["frame.time_epoch"]),
            "src": row["ip.src"],
            "dst": row["ip.dst"],
            "dport": row.get("tcp.dstport") or "",
            "syn": row.get("tcp.flags.syn") in ("1", "True", "true"),
            "ack": row.get("tcp.flags.ack") in ("1", "True", "true"),
        })
    return packets


def read_events(path):
    """Return a list of events. wevtutil writes <Event> blocks with no outer element, so add one."""
    raw = open(path, "rb").read()
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    root = ET.fromstring("<Events>" + text + "</Events>")
    events = []
    for ev in root.findall("e:Event", EV_NS):
        s = ev.find("e:System", EV_NS)
        data = {d.get("Name"): (d.text or "") for d in ev.findall(".//e:EventData/e:Data", EV_NS)}
        events.append({
            "t": parse_time(s.find("e:TimeCreated", EV_NS).get("SystemTime")),
            "id": int(s.find("e:EventID", EV_NS).text),
            "channel": (s.find("e:Channel", EV_NS).text or ""),
            "data": data,
        })
    events.sort(key=lambda x: x["t"])
    return events


def clean_ip(value):
    value = (value or "").strip()
    return "" if value in ("-", "::1", "127.0.0.1") else value


def from_collector(data):
    return (data.get("WorkstationName", "").upper() == COLLECTOR_NAME
            or clean_ip(data.get("IpAddress")) == COLLECTOR_IP)


# ---------- rules ----------
def rule_port_scan(packets):
    """One source sends SYN-only packets to SCAN_PORTS or more different ports on one host within SCAN_WINDOW seconds."""
    alerts = []
    groups = defaultdict(list)
    for p in packets:
        if p["syn"] and not p["ack"] and p["dport"]:
            groups[(p["src"], p["dst"])].append(p)
    for (src, dst), pk in groups.items():
        pk.sort(key=lambda x: x["t"])
        quiet_until = 0
        for i, p in enumerate(pk):
            if p["t"] < quiet_until:
                continue
            window = [q for q in pk[i:] if q["t"] - p["t"] <= SCAN_WINDOW]
            ports = {q["dport"] for q in window}
            if len(ports) >= SCAN_PORTS:
                alerts.append({"t": p["t"], "rule": "port scan", "source": "capture",
                               "src": src, "dst": dst,
                               "evidence": "SYN packets to %d different ports within %d seconds" % (len(ports), SCAN_WINDOW)})
                quiet_until = p["t"] + SCAN_WINDOW
    return alerts


def rule_failed_logons(events):
    """FAIL_COUNT or more failed logons (4625) from one address within FAIL_WINDOW seconds,
    or a successful logon (4624) right after failures."""
    alerts = []
    fails = defaultdict(list)
    quiet_until = defaultdict(float)
    for ev in events:
        d = ev["data"]
        ip = clean_ip(d.get("IpAddress"))
        if not ip or from_collector(d):
            continue
        if ev["id"] == 4625:
            fails[ip].append(ev["t"])
            recent = [t for t in fails[ip] if ev["t"] - t <= FAIL_WINDOW]
            if len(recent) >= FAIL_COUNT and ev["t"] >= quiet_until[ip]:
                alerts.append({"t": ev["t"], "rule": "weak-password login (many failures)", "source": "log",
                               "src": ip, "dst": "VM1",
                               "evidence": "%d failed logons (4625) for %s in %d seconds" % (
                                   len(recent), d.get("TargetUserName", "?"), FAIL_WINDOW)})
                quiet_until[ip] = ev["t"] + FAIL_WINDOW
        elif ev["id"] == 4624 and d.get("LogonType") == "3":
            recent = [t for t in fails[ip] if ev["t"] - t <= FAIL_WINDOW]
            if len(recent) >= 3:
                alerts.append({"t": ev["t"], "rule": "weak-password login (success after failures)", "source": "log",
                               "src": ip, "dst": "VM1",
                               "evidence": "logon (4624) for %s after %d failures" % (
                                   d.get("TargetUserName", "?"), len(recent))})
    return alerts


def rule_share_access(events):
    """Share access (5140 or 5145) by a non-administrator account from an address not on the normal list."""
    alerts = []
    seen = {}
    for ev in events:
        if ev["id"] not in (5140, 5145):
            continue
        d = ev["data"]
        ip = clean_ip(d.get("IpAddress"))
        account = d.get("SubjectUserName", "")
        if not ip or from_collector(d) or ip in NORMAL_SOURCES:
            continue
        if account.lower() in ADMIN_ACCOUNTS or account.endswith("$"):
            continue
        share = d.get("ShareName", "")
        key = (ip, account, share)
        if key in seen and ev["t"] - seen[key] < SCAN_WINDOW:
            continue                      # 5140 and 5145 often come in pairs
        seen[key] = ev["t"]
        alerts.append({"t": ev["t"], "rule": "share access", "source": "log",
                       "src": ip, "dst": "VM1",
                       "evidence": "%s opened %s (event %d)" % (account, share, ev["id"])})
    return alerts


def rule_lateral(events):
    """A network logon (4624, type 3) followed within LATERAL_WINDOW seconds by administrative share
    access or a process started remotely (Sysmon event 1)."""
    alerts = []
    logons = [e for e in events if e["id"] == 4624 and e["data"].get("LogonType") == "3"
              and not from_collector(e["data"]) and clean_ip(e["data"].get("IpAddress"))]
    for lg in logons:
        ip = clean_ip(lg["data"].get("IpAddress"))
        for ev in events:
            if not (0 <= ev["t"] - lg["t"] <= LATERAL_WINDOW):
                continue
            d = ev["data"]
            hit = None
            if ev["id"] in (5140, 5145) and clean_ip(d.get("IpAddress")) == ip \
                    and d.get("ShareName", "").lower().endswith(ADMIN_SHARES):
                hit = "administrative share %s" % d.get("ShareName")
            elif ev["id"] == 1 and "sysmon" in ev["channel"].lower() \
                    and d.get("ParentImage", "").lower().rsplit("\\", 1)[-1] in REMOTE_PARENTS:
                hit = "remote process %s" % d.get("Image", "?")
            if hit:
                alerts.append({"t": ev["t"], "rule": "lateral movement", "source": "log",
                               "src": ip, "dst": "VM1",
                               "evidence": "network logon for %s then %s" % (
                                   lg["data"].get("TargetUserName", "?"), hit)})
                break
    return alerts


def rule_log_clearing(events):
    """Event 1102 (Security log cleared) or 104 (another log cleared)."""
    alerts = []
    for ev in events:
        if ev["id"] in (1102, 104):
            who = ev["data"].get("SubjectUserName", "")
            alerts.append({"t": ev["t"], "rule": "log clearing", "source": "log",
                           "src": "", "dst": "VM1",
                           "evidence": "event %d (%s log cleared)%s" % (
                               ev["id"], ev["channel"] or "?", " by " + who if who else "")})
    return alerts


def correlate(alerts):
    """Mark an alert 'high' when a capture alert and a log alert from the same address are within CORRELATE_WINDOW seconds."""
    for a in alerts:
        a["confidence"] = "normal"
    for a in alerts:
        for b in alerts:
            if a is b or not a["src"] or a["src"] != b["src"]:
                continue
            if a["source"] != b["source"] and abs(a["t"] - b["t"]) <= CORRELATE_WINDOW:
                a["confidence"] = "high"
    return alerts


def main():
    ap = argparse.ArgumentParser(description="COMP-324 lab detector")
    ap.add_argument("--pcap", help="capture file (.pcapng) or a CSV made with tshark")
    ap.add_argument("--events", help="forwarded events exported as XML")
    ap.add_argument("--out", default="alerts.csv")
    args = ap.parse_args()
    if not args.pcap and not args.events:
        ap.error("give --pcap, --events, or both")

    alerts = []
    if args.pcap:
        packets = read_packets(args.pcap)
        print("read %d packets" % len(packets))
        alerts += rule_port_scan(packets)
    if args.events:
        events = read_events(args.events)
        print("read %d events" % len(events))
        alerts += rule_failed_logons(events)
        alerts += rule_share_access(events)
        alerts += rule_lateral(events)
        alerts += rule_log_clearing(events)

    alerts = correlate(sorted(alerts, key=lambda a: a["t"]))
    with open(args.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["time_utc", "rule", "source", "from", "target", "confidence", "evidence"])
        for a in alerts:
            w.writerow([iso(a["t"]), a["rule"], a["source"], a["src"], a["dst"], a["confidence"], a["evidence"]])
    print("wrote %d alerts to %s" % (len(alerts), args.out))
    for a in alerts:
        print("%s  %-45s from %-12s [%s]" % (iso(a["t"]), a["rule"], a["src"] or "-", a["confidence"]))


if __name__ == "__main__":
    main()