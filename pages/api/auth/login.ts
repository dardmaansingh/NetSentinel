import type { NextApiRequest, NextApiResponse } from 'next';
import { db, DatabaseManager } from '@/database/db';
import { setSessionCookie } from '@/lib/auth';

// POST /api/auth/login — verify salted PBKDF2 password hash and issue session cookie
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).json({ detail: 'Method not allowed' });

  try {
    await db.initialize();
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');

    if (!username || !password) {
      return res.status(400).json({ detail: 'Username and password are required.' });
    }

    const userRow = db.queryOne<any>(
      'SELECT * FROM users WHERE LOWER(username) = LOWER(?) AND is_active = 1',
      [username]
    );

    const storedHash = userRow?.password_hash || userRow?.hashed_password;
    if (!userRow || !DatabaseManager.verifyPassword(password, storedHash)) {
      return res.status(401).json({ detail: 'Invalid username or password.' });
    }

    const user = {
      id: userRow.id || userRow.user_id,
      username: userRow.username,
      full_name: userRow.full_name,
      email: userRow.email,
      role: userRow.role || 'analyst',
    };

    setSessionCookie(res, user);
    return res.status(200).json({ authenticated: true, user });
  } catch (err: unknown) {
    console.error('[Login Error]', err);
    return res.status(500).json({ detail: err instanceof Error ? err.message : 'Login failed' });
  }
}
