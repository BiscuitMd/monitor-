export default async function handler(req, res) {
  const token = req.query.k || req.headers['x-view-token'];
  if (!process.env.VIEW_TOKEN || token !== process.env.VIEW_TOKEN)
    return res.status(401).json({ error: 'token salah' });

  try {
    const target = Number(req.query.target);
    let url = `${process.env.SUPABASE_URL}/rest/v1/attack_events?order=ts.desc&limit=200`;
    if (Number.isInteger(target)) url += `&target_id=eq.${target}`;
    if (req.query.since) url += `&ts=gt.${encodeURIComponent(req.query.since)}`;

    const r = await fetch(url, {
      headers: {
        apikey: process.env.SUPABASE_KEY,
        Authorization: `Bearer ${process.env.SUPABASE_KEY}`,
      },
    });
    const data = await r.json();
    if (!r.ok) return res.status(500).json({ error: data.message || 'gagal baca event' });
    return res.status(200).json(data);
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}