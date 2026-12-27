"""Runs all three rules against harmless positive and negative samples.

Needs: pip install -r requirements.txt, plus the suricata package.
Usage: python3 tests/validate.py
"""
import base64
import hashlib
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import yara
from scapy.all import DNS, DNSQR, IP, UDP, Ether, wrpcap
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests" / "output"
OUT.mkdir(exist_ok=True)
failures = 0


def check(name, got, expected):
    global failures
    ok = got == expected
    failures += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name}: alerts={got}, expected={expected}")


def encode(command):
    return base64.b64encode(command.encode("utf-16le")).decode()


# ---------- Sigma ----------
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
EXPLORER = r"C:\Windows\explorer.exe"
WORD = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
iex = encode("IEX (Write-Output 'sigma-test')")
plain = encode("Get-Date; Get-Service")

events = [
    # name, image, command line, parent, expected
    ("hidden + encoded", PS, f"powershell.exe -NoP -W Hidden -enc {plain}", EXPLORER, 1),
    ("encoded IEX only", PS, f"powershell.exe -e {iex}", EXPLORER, 1),
    ("Word parent", PS, f"powershell.exe -EncodedCommand {plain}", WORD, 1),
    ("bypass + encoded", PS, f"powershell.exe -ep bypass -ec {plain}", EXPLORER, 1),
    ("encoded, no indicator", PS, f"powershell.exe -enc {plain}", EXPLORER, 0),
    ("bypass script, not encoded", PS, r"powershell.exe -ExecutionPolicy Bypass -File C:\Scripts\backup.ps1", EXPLORER, 0),
    ("-Encoding parameter", PS, "powershell.exe -w hidden Get-Content a.txt -Encoding UTF8", EXPLORER, 0),
    ("other process", r"C:\Tools\app.exe", f"app.exe -w hidden -enc {plain}", EXPLORER, 0),
]
rule = SigmaCollection.from_yaml(
    (ROOT / "sigma/proc_creation_win_powershell_encoded_susp.yml").read_text()
)
query = sqliteBackend().convert(rule)[0].replace("<TABLE_NAME>", "logs")
log_file = OUT / "sigma_events.jsonl"
with log_file.open("w") as handle:
    for name, image, cmd, parent, expected in events:
        original = "PowerShell.EXE" if image == PS else "app.exe"
        event = {"EventID": 1, "Image": image, "OriginalFileName": original,
                 "CommandLine": cmd, "ParentImage": parent}
        handle.write(json.dumps(event) + "\n")
        db = sqlite3.connect(":memory:")
        db.create_function("REGEXP", 2, lambda p, v: bool(re.search(p, v or "")))
        db.execute("CREATE TABLE logs (EventID, Image, OriginalFileName, CommandLine, ParentImage)")
        db.execute("INSERT INTO logs VALUES (?,?,?,?,?)", tuple(event.values()))
        check(f"Sigma / {name}", len(db.execute(query).fetchall()), expected)

# ---------- YARA ----------
# Every line is a VBA comment, so the sample does nothing if opened.
HEADER = 'Attribute VB_Name = "ThisDocument"\n'
samples = [
    ("auto-run + launcher + download",
     HEADER + "' AutoOpen\n' WScript.Shell\n' MSXML2.XMLHTTP\n", 1),
    ("auto-run + launcher + Chr() chain",
     HEADER + "' Document_Open\n' Shell.Application\n' Chr(72) & Chr(101) & Chr(108) & Chr(108) & Chr(111)\n", 1),
    ("auto-run formatting macro",
     HEADER + "Sub Workbook_Open()\n  Range(\"A1\").Font.Bold = True\nEnd Sub\n", 0),
    ("article text about macros",
     "AutoOpen, WScript.Shell and MSXML2.XMLHTTP are common in malware.\n", 0),
]
rules = yara.compile(str(ROOT / "yara/susp_office_macro_autoexec.yar"))
for number, (name, text, expected) in enumerate(samples, 1):
    sample = OUT / f"yara_sample_{number}.txt"
    sample.write_text(text)
    check(f"YARA / {name}", len(rules.match(str(sample))), expected)

# ---------- Suricata ----------


def dns_pcap(name, queries, seconds_apart=1.0):
    packets = []
    for i, query_name in enumerate(queries):
        packet = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                  / IP(src="192.168.1.50", dst="8.8.8.8")
                  / UDP(sport=40000 + i, dport=53)
                  / DNS(id=i, rd=1, qd=DNSQR(qname=query_name)))
        packet.time = 1_700_000_000 + i * seconds_apart
        packets.append(packet)
    path = OUT / f"{name}.pcap"
    wrpcap(str(path), packets)
    return path


def label(i, size):
    return hashlib.sha256(str(i).encode()).hexdigest()[:size]


captures = [
    ("tunnel, 30 queries in 30s", "dns_tunnel", [f"{label(i, 60)}.t.example.com" for i in range(30)], 1.0, 1),
    ("only 10 long queries", "dns_few", [f"{label(i, 60)}.t.example.com" for i in range(10)], 1.0, 0),
    ("SHA-1 lookups (40 chars)", "dns_sha1", [f"{label(i, 40)}.av.example.com" for i in range(30)], 1.0, 0),
    ("normal browsing", "dns_normal", [f"www{i}.example.com" for i in range(30)], 1.0, 0),
    ("slow tunnel, 1 query per 10s", "dns_slow", [f"{label(i, 60)}.t.example.com" for i in range(30)], 10.0, 0),
]
for name, filename, queries, gap, expected in captures:
    pcap = dns_pcap(filename, queries, gap)
    log_dir = OUT / filename
    log_dir.mkdir(exist_ok=True)
    fast_log = log_dir / "fast.log"
    fast_log.unlink(missing_ok=True)
    subprocess.run(
        ["suricata", "-r", str(pcap), "-S", str(ROOT / "suricata/dns_tunneling.rules"),
         "-l", str(log_dir), "-k", "none"],
        check=True, capture_output=True, text=True)
    alerts = fast_log.read_text().count("1:1000001:") if fast_log.exists() else 0
    check(f"Suricata / {name}", alerts, expected)

print("\nAll tests passed." if not failures else f"\n{failures} test(s) failed.")
sys.exit(bool(failures))
