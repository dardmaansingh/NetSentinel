import type { NextApiRequest, NextApiResponse } from 'next';
import { db, DatabaseManager } from '@/database/db';
import { setSessionCookie } from '@/lib/auth';

// POST /api/auth/register — fast user registration with PBKDF2 salted hash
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

    const existing = db.queryOne<{ id: string }>('SELECT id FROM users WHERE LOWER(username) = LOWER(?)', [username]);
    if (existing) {
      return res.status(409).json({ detail: 'Username is already registered. Please sign in.' });
    }

    const { hash } = DatabaseManager.hashPassword(password);
    const id = `USR-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
    const now = new Date().toISOString();

    db.execute(
      `INSERT INTO users (id, user_id, username, password_hash, hashed_password, role, full_name, email, is_active, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
      [id, id, username, hash, hash, 'analyst', fullName, email, now]
    );
    db.saveImmediate();

    const user = { id, username, full_name: fullName, email, role: 'analyst', created_at: now };
    setSessionCookie(res, user);

    return res.status(201).json({ authenticated: true, user });
  } catch (err: unknown) {
    console.error('[Register Error]', err);
    return res.status(500).json({ detail: err instanceof Error ? err.message : 'Registration failed' });
  }
}
