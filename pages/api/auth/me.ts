import type { NextApiRequest, NextApiResponse } from 'next';
import { getSessionUser } from '@/lib/auth';

// GET /api/auth/me — returns session status cleanly (HTTP 200 even when guest)
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const user = getSessionUser(req);
  return res.status(200).json({
    authenticated: Boolean(user),
    user: user || null,
  });
}
