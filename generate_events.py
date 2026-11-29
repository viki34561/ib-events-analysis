"""Этап 1. Генерация events.json в структуре из примера: {"events": [...]}."""
import json
import random
from datetime import datetime, timedelta

random.seed(42)
N_EVENTS = 500

# (signature, вес) — сигнатуры в стиле Snort/Cisco Talos, как в примере
SIGNATURES = [
    ("MALWARE-CNC Win.Trojan.Jadtre variant outbound connection", 22),
    ("PROTOCOL-SCAN SSH scan detected",                           20),
    ("SERVER-WEBAPP SQL injection attempt",                       15),
    ("POLICY-OTHER External DNS query detected",                  14),
    ("MALWARE-OTHER Win.Trojan.Agent download attempt",           10),
    ("OS-WINDOWS Microsoft Windows SMB remote code execution attempt", 7),
    ("SERVER-OTHER OpenSSL Heartbleed information disclosure attempt", 5),
    ("INDICATOR-COMPROMISE Suspicious outbound connection to known bad IP", 4),
    ("PROTOCOL-ICMP Large ICMP packet - possible tunnel",          3),
]

start = datetime(2023, 8, 21, 8, 0, 0)
events = []
for _ in range(N_EVENTS):
    sig = random.choices(SIGNATURES, weights=[s[1] for s in SIGNATURES], k=1)[0][0]
    ts = start + timedelta(seconds=random.randint(0, 7 * 24 * 3600))
    events.append({
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S"),
        "signature": sig,
        "src_ip": f"10.0.{random.randint(0, 5)}.{random.randint(2, 254)}",
        "dst_ip": f"192.168.{random.randint(0, 3)}.{random.randint(2, 254)}",
        "severity": random.randint(1, 3),
    })

events.sort(key=lambda e: e["timestamp"])
with open("events.json", "w", encoding="utf-8") as f:
    json.dump({"events": events}, f, ensure_ascii=False, indent=2)

print(f"Сгенерировано {len(events)} событий -> events.json")