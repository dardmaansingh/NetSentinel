import type { NextApiRequest, NextApiResponse } from 'next';
import { clearSessionCookie } from '@/lib/auth';

// POST /api/auth/logout
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  clearSessionCookie(res);
  return res.status(200).json({ authenticated: false, user: null });
}
