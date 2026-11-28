export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  if (req.headers['x-secret'] !== process.env.INGEST_SECRET) return res.status(401).end();

  const e = req.body || {};
  const r = await fetch(`${process.env.SUPABASE_URL}/rest/v1/attack_events`, {
    method: 'POST',
    headers: {
      apikey: process.env.SUPABASE_KEY,
      Authorization: `Bearer ${process.env.SUPABASE_KEY}`,
      'Content-Type': 'application/json',
      Prefer: 'return=minimal',
    },
    body: JSON.stringify({
      target_id: e.target_id, site: e.site, ip: e.ip, path: e.path,
      method: e.method, status: e.status, action: e.action,
      label: e.label, reason: e.reason, ua: e.ua,
    }),
  });
  res.status(r.ok ? 200 : 500).end();
}
