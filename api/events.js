export default async function handler(req, res) {
  if (req.query.k !== process.env.VIEW_TOKEN) return res.status(401).end();

  const target = req.query.target;
  let url = `${process.env.SUPABASE_URL}/rest/v1/attack_events?order=ts.desc&limit=200`;
  if (target) url += `&target_id=eq.${encodeURIComponent(target)}`;
  if (req.query.since) url += `&ts=gt.${encodeURIComponent(req.query.since)}`;

  const r = await fetch(url, {
    headers: {
      apikey: process.env.SUPABASE_KEY,
      Authorization: `Bearer ${process.env.SUPABASE_KEY}`,
    },
  });
  res.status(200).json(await r.json());
}
