const H = () => ({
  apikey: process.env.SUPABASE_KEY,
  Authorization: `Bearer ${process.env.SUPABASE_KEY}`,
  'Content-Type': 'application/json',
});
const BASE = () => `${process.env.SUPABASE_URL}/rest/v1/targets`;
const DOMAIN = /^([a-z0-9-]+\.)+[a-z]{2,}$/i;

function readBody(req) {
  if (!req.body) return {};
  if (typeof req.body === 'string') {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  return req.body;
}

export default async function handler(req, res) {
  const token = req.query.k || req.headers['x-view-token'];
  if (!process.env.VIEW_TOKEN || token !== process.env.VIEW_TOKEN)
    return res.status(401).json({ error: 'token salah' });

  try {
    if (req.method === 'GET') {
      const r = await fetch(`${BASE()}?order=id.asc`, { headers: H() });
      const data = await r.json();
      if (!r.ok) return res.status(500).json({ error: data.message || 'gagal baca database' });
      return res.status(200).json(data);
    }

    if (req.method === 'POST') {
      const b = readBody(req);
      const domain = String(b.domain || '').trim().toLowerCase()
        .replace(/^https?:\/\//, '').replace(/\/.*$/, '');
      const path = String(b.path || '/').trim() || '/';
      if (!DOMAIN.test(domain))
        return res.status(400).json({ error: `domain tidak valid: "${domain}"` });

      const r = await fetch(BASE(), {
        method: 'POST',
        headers: { ...H(), Prefer: 'return=representation' },
        body: JSON.stringify({ domain, path }),
      });
      const data = await r.json();
      if (!r.ok) return res.status(500).json({ error: data.message || 'gagal simpan ke database' });
      return res.status(200).json(data);
    }

    if (req.method === 'DELETE') {
      const id = Number(req.query.id);
      if (!Number.isInteger(id)) return res.status(400).json({ error: 'id tidak valid' });
      const r = await fetch(`${BASE()}?id=eq.${id}`, { method: 'DELETE', headers: H() });
      return res.status(r.ok ? 200 : 500).json({ ok: r.ok });
    }

    return res.status(405).json({ error: 'method tidak diizinkan' });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}