const H = () => ({
  apikey: process.env.SUPABASE_KEY,
  Authorization: `Bearer ${process.env.SUPABASE_KEY}`,
  'Content-Type': 'application/json',
});
const BASE = () => `${process.env.SUPABASE_URL}/rest/v1/targets`;
const DOMAIN = /^([a-z0-9-]+\.)+[a-z]{2,}$/i;

export default async function handler(req, res) {
  if ((req.query.k || req.headers['x-view-token']) !== process.env.VIEW_TOKEN)
    return res.status(401).end();

  if (req.method === 'GET') {
    const r = await fetch(`${BASE()}?order=id.asc`, { headers: H() });
    return res.status(200).json(await r.json());
  }
  if (req.method === 'POST') {
    const domain = String(req.body?.domain || '').trim().toLowerCase()
      .replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    const path = String(req.body?.path || '/').trim() || '/';
    if (!DOMAIN.test(domain)) return res.status(400).json({ error: 'domain tidak valid' });
    const r = await fetch(BASE(), {
      method: 'POST',
      headers: { ...H(), Prefer: 'return=representation' },
      body: JSON.stringify({ domain, path }),
    });
    return res.status(r.ok ? 200 : 500).json(await r.json());
  }
  if (req.method === 'DELETE') {
    await fetch(`${BASE()}?id=eq.${encodeURIComponent(req.query.id)}`, {
      method: 'DELETE', headers: H(),
    });
    return res.status(200).json({ ok: true });
  }
  res.status(405).end();
}
