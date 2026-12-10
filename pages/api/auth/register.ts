import type { NextApiRequest, NextApiResponse } from 'next';
import { db, DatabaseManager } from '@/database/db';
import { setSessionCookie } from '@/lib/auth';
import { e4ManagementEngine } from '@engines/e4_storage';

// POST /api/auth/register — fast user registration with PBKDF2 salted hash via E4
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).json({ detail: 'Method not allowed' });

  try {
    await db.initialize();
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const email = req.body?.email ? String(req.body.email).trim() : null;
    const fullName = req.body?.full_name ? String(req.body.full_name).trim() : username;

    if (username.length < 3) {
      return res.status(400).json({ detail: 'Username must be at least 3 characters.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ detail: 'Password must be at least 6 characters.' });
    }

    const existing = e4ManagementEngine.getUserByUsername(username);
    if (existing) {
      return res.status(409).json({ detail: 'Username is already registered. Please sign in.' });
    }

    const { hash } = DatabaseManager.hashPassword(password);
    const user = e4ManagementEngine.createUser({
      username,
      passwordHash: hash,
      fullName,
      email,
      role: 'analyst',
    });

    setSessionCookie(res, user);
    return res.status(201).json({ authenticated: true, user });
  } catch (err: unknown) {
    console.error('[Register Error]', err);
    return res.status(500).json({ detail: err instanceof Error ? err.message : 'Registration failed' });
  }
}
