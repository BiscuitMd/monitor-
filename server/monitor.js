#!/usr/bin/env node
/**
 * Pengirim log di server Nginx. Membaca daftar domain dari dashboard,
 * memantau access log per domain, dan mengirim setiap event ke Vercel.
 */
const fs = require('fs');
const path = require('path');

const DASH = process.env.DASH_URL || 'https://monitor-server-ten.vercel.app';
const VIEW_TOKEN = process.env.VIEW_TOKEN || '';
const INGEST_SECRET = process.env.INGEST_SECRET || '';
const LOG_DIR = process.env.LOG_DIR || '/var/log/nginx';
const WINDOW = Number(process.env.WINDOW_SECONDS || 10);
const IP_TH = Number(process.env.IP_THRESHOLD || 50);
const GLOBAL_TH = Number(process.env.GLOBAL_THRESHOLD || 200);
const STATE_DIR = path.join(__dirname, 'state');
fs.mkdirSync(STATE_DIR, { recursive: true });

// Format Nginx combined: IP - - [time] "METHOD PATH ..." STATUS SIZE "ref" "UA"
const LOG_RE = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/;
const BLOCK = new Set([401, 403, 429, 444, 499, 502, 503, 504]);
const BAD_UA = ['sqlmap', 'nikto', 'masscan', 'nmap', 'zgrab', 'dirbuster', 'gobuster', 'hydra', 'scrapy'];

const log = (...a) => console.log(new Date().toISOString(), ...a);

// Parse "10/Oct/2026:13:55:36 +0700" menjadi Date
const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
function parseTime(s) {
  const m = s.match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{2})(\d{2})$/);
  if (!m) return null;
  const [, d, mon, y, H, M, S, tzh, tzm] = m;
  const offset = (tzh[0] === '-' ? -1 : 1) * (Math.abs(Number(tzh)) * 60 + Number(tzm));
  return new Date(Date.UTC(+y, MONTHS[mon], +d, +H, +M, +S) - offset * 60000);
}

function parseLine(line) {
  const m = LOG_RE.exec(line);
  if (!m) return null;
  const ts = parseTime(m[2]);
  if (!ts) return null;
  return { ip: m[1], time: ts, method: m[3], path: m[4], status: Number(m[5]), ua: m[6] || '-' };
}

async function http(method, url, body, headers = {}) {
  const res = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) throw new Error(`${method} ${url} -> ${res.status}`);
  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

async function fetchTargets() {
  return (await http('GET', `${DASH}/api/targets?k=${encodeURIComponent(VIEW_TOKEN)}`)) || [];
}

async function sendEvent(ev) {
  try {
    await http('POST', `${DASH}/api/ingest`, ev, { 'X-Secret': INGEST_SECRET });
  } catch (e) {
    log('gagal kirim event:', e.message);
  }
}

class Watcher {
  constructor(t) {
    this.id = t.id;
    this.domain = t.domain;
    this.prefix = t.path || '/';
    this.logPath = path.join(LOG_DIR, `${this.domain}.access.log`);
    this.posFile = path.join(STATE_DIR, `${this.id}.pos`);
    this.ipTimes = new Map();   // ip -> array timestamp (ms)
    this.secCount = new Map();  // detik -> jumlah request
    this.running = false;
  }

  loadPos() {
    try { return Number(fs.readFileSync(this.posFile, 'utf8')); } catch { return null; }
  }
  savePos(p) {
    fs.writeFileSync(this.posFile, String(p));
  }

  async process(r) {
    if (!r.path.split('?')[0].startsWith(this.prefix)) return;

    const now = r.time.getTime();
    const q = (this.ipTimes.get(r.ip) || []).filter(t => now - t <= WINDOW * 1000);
    q.push(now);
    this.ipTimes.set(r.ip, q);
    const rate = q.length;

    const action = BLOCK.has(r.status) ? 'DIBLOKIR' : 'DITERIMA';
    let label = 'NORMAL', reason = '';
    if (rate >= IP_TH) {
      label = 'BERBAHAYA';
      reason = `${rate} req/${WINDOW}s dari IP ini`;
    } else if (rate >= Math.floor(IP_TH / 2) || BAD_UA.some(k => r.ua.toLowerCase().includes(k))) {
      label = 'MENCURIGAKAN';
      reason = rate >= Math.floor(IP_TH / 2) ? `${rate} req/${WINDOW}s` : 'User-Agent mencurigakan';
    }

    const sec = Math.floor(now / 1000);
    const cnt = (this.secCount.get(sec) || 0) + 1;
    this.secCount.set(sec, cnt);
    if (cnt >= GLOBAL_TH) {
      label = 'BERBAHAYA';
      reason = (reason ? reason + '; ' : '') + `lonjakan ${cnt} req/detik (DDoS?)`;
    }
    for (const k of this.secCount.keys()) if (sec - k > 60) this.secCount.delete(k);

    await sendEvent({
      target_id: this.id, site: this.domain, ip: r.ip, path: r.path,
      method: r.method, status: r.status, action, label, reason, ua: r.ua,
    });
  }

  async run() {
    log('pantau', this.domain, '->', this.logPath);
    while (true) {
      try {
        if (!fs.existsSync(this.logPath)) { await sleep(5000); continue; }
        const size = fs.statSync(this.logPath).size;
        let pos = this.loadPos();
        if (pos === null) pos = size;           // pertama kali: mulai dari akhir file
        if (pos > size) pos = 0;                // log dirotasi

        const fd = fs.openSync(this.logPath, 'r');
        const buf = Buffer.alloc(64 * 1024);
        let leftover = '';
        while (true) {
          const n = fs.readSync(fd, buf, 0, buf.length, pos);
          if (n === 0) {
            this.savePos(pos);
            await sleep(500);
            if (fs.statSync(this.logPath).size < pos) break; // dirotasi, buka ulang
            continue;
          }
          pos += n;
          const lines = (leftover + buf.toString('utf8', 0, n)).split('\n');
          leftover = lines.pop();
          for (const line of lines) {
            const r = parseLine(line);
            if (r) await this.process(r);
          }
          this.savePos(pos);
        }
        fs.closeSync(fd);
      } catch (e) {
        log(this.domain, 'error:', e.message);
        await sleep(5000);
      }
    }
  }
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

async function main() {
  if (!VIEW_TOKEN || !INGEST_SECRET) {
    console.error('Set env VIEW_TOKEN dan INGEST_SECRET dulu');
    process.exit(1);
  }
  const watchers = new Map();
  while (true) {
    try {
      for (const t of await fetchTargets()) {
        if (!watchers.has(t.id)) {
          const w = new Watcher(t);
          watchers.set(t.id, w);
          w.run();
        }
      }
    } catch (e) {
      log('gagal ambil target:', e.message);
    }
    await sleep(60000);
  }
}

main();