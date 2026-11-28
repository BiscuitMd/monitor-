#!/usr/bin/env python3
"""
Pengirim log di server Anda. Membaca daftar domain dari dashboard,
memantau access log Nginx per domain, dan mengirim setiap kejadian ke Vercel.
"""
import json, logging, os, re, sys, threading, time, urllib.request
from collections import defaultdict, deque
from datetime import datetime
from urllib.parse import urlparse

DASH = os.environ.get("DASH_URL", "https://project-anda.vercel.app")
VIEW_TOKEN = os.environ.get("VIEW_TOKEN", "")
INGEST_SECRET = os.environ.get("INGEST_SECRET", "")
LOG_DIR = os.environ.get("LOG_DIR", "/var/log/nginx")
WINDOW = int(os.environ.get("WINDOW_SECONDS", 10))
IP_TH = int(os.environ.get("IP_THRESHOLD", 50))
GLOBAL_TH = int(os.environ.get("GLOBAL_THRESHOLD", 200))
STATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state")
os.makedirs(STATE_DIR, exist_ok=True)

LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) \S+'
    r'(?: "[^"]*" "(?P<ua>[^"]*)")?'
)
TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"
BLOCK = {401, 403, 429, 444, 499, 502, 503, 504}
BAD_UA = ["sqlmap", "nikto", "masscan", "nmap", "zgrab", "dirbuster", "gobuster", "hydra", "scrapy"]

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("monitor")


def http(method, url, body=None, headers=None, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


def fetch_targets():
    return http("GET", f"{DASH}/api/targets?k={VIEW_TOKEN}") or []


def send_event(ev):
    try:
        http("POST", f"{DASH}/api/ingest", ev, {"X-Secret": INGEST_SECRET}, timeout=5)
    except Exception as e:
        log.error("gagal kirim event: %s", e)


def parse_line(line):
    m = LOG_RE.search(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group("time"), TIME_FMT)
    except ValueError:
        return None
    return {"ip": m.group("ip"), "time": ts, "method": m.group("method"),
            "path": m.group("path"), "status": int(m.group("status")),
            "ua": m.group("ua") or "-"}


class Watcher(threading.Thread):
    def __init__(self, t):
        super().__init__(daemon=True)
        self.id = t["id"]
        self.domain = t["domain"]
        self.prefix = t.get("path") or "/"
        self.log_path = os.path.join(LOG_DIR, f"{self.domain}.access.log")
        self.pos_file = os.path.join(STATE_DIR, f"{self.id}.pos")
        self.ip_times = defaultdict(deque)
        self.sec_count = defaultdict(int)
        self.last_alert = {}

    def _pos(self):
        try:
            return int(open(self.pos_file).read())
        except Exception:
            return None

    def _save(self, p):
        with open(self.pos_file, "w") as f:
            f.write(str(p))

    def _process(self, r):
        if not r["path"].split("?")[0].startswith(self.prefix):
            return
        ip, ts = r["ip"], r["time"]
        q = self.ip_times[ip]
        q.append(ts)
        while q and (ts - q[0]).total_seconds() > WINDOW:
            q.popleft()
        rate = len(q)
        action = "DIBLOKIR" if r["status"] in BLOCK else "DITERIMA"
        label, reason = "NORMAL", ""
        if rate >= IP_TH:
            label, reason = "BERBAHAYA", f"{rate} req/{WINDOW}s dari IP ini"
        elif rate >= IP_TH // 2 or any(k in r["ua"].lower() for k in BAD_UA):
            label = "MENCURIGAKAN"
            reason = f"{rate} req/{WINDOW}s" if rate >= IP_TH // 2 else "User-Agent mencurigakan"

        sec = ts.replace(microsecond=0)
        self.sec_count[sec] += 1
        if self.sec_count[sec] >= GLOBAL_TH:
            label = "BERBAHAYA"
            reason = (reason + "; " if reason else "") + f"lonjakan {self.sec_count[sec]} req/detik (DDoS?)"
        for k in [k for k in self.sec_count if (sec - k).total_seconds() > 60]:
            del self.sec_count[k]

        send_event({
            "target_id": self.id, "site": self.domain, "ip": ip, "path": r["path"],
            "method": r["method"], "status": r["status"], "action": action,
            "label": label, "reason": reason, "ua": r["ua"],
        })

    def run(self):
        log.info("pantau %s -> %s", self.domain, self.log_path)
        while True:
            try:
                if not os.path.exists(self.log_path):
                    time.sleep(5)
                    continue
                size = os.path.getsize(self.log_path)
                pos = self._pos()
                if pos is None or pos > size:
                    pos = size if pos is None else 0
                with open(self.log_path, "r", encoding="utf-8", errors="ignore") as f:
                    f.seek(pos)
                    while True:
                        line = f.readline()
                        if not line:
                            self._save(f.tell())
                            time.sleep(0.5)
                            if os.path.getsize(self.log_path) < f.tell():
                                break  # log dirotasi
                            continue
                        r = parse_line(line)
                        if r:
                            self._process(r)
                        self._save(f.tell())
            except Exception as e:
                log.error("%s error: %s", self.domain, e)
                time.sleep(5)


def main():
    if not VIEW_TOKEN or not INGEST_SECRET:
        sys.exit("Set env VIEW_TOKEN dan INGEST_SECRET dulu")
    watchers = {}
    while True:
        try:
            for t in fetch_targets():
                if t["id"] not in watchers:
                    w = Watcher(t)
                    w.start()
                    watchers[t["id"]] = w
        except Exception as e:
            log.error("gagal ambil target: %s", e)
        time.sleep(60)


if __name__ == "__main__":
    main()
