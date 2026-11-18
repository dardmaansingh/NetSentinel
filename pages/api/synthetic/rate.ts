import type { NextApiRequest, NextApiResponse } from 'next';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end();
  const { events_per_second } = req.body ?? {};
  res.status(200).json({ status: 'ok', events_per_second: events_per_second ?? 2 });
}
