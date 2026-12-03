/**
 * Lightweight HMAC-SHA256 Cookie Session Authentication Utility.
 * Gives instant, low-latency user auth for Register / Login / CSV Upload without blocking public dashboard views.
 */

import crypto from 'crypto';
import type { NextApiRequest, NextApiResponse } from 'next';
import { UserAccount } from '../types';

const COOKIE_NAME = 'netsentinel_session';
const SESSION_SECRET = process.env.SESSION_SECRET || 'netsentinel-academic-soc-secret-2026';
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days

interface SessionPayload {
  id: string;
  username: string;
  role: string;
  email?: string | null;
  full_name?: string | null;
  exp: number;
}

// Sign session payload using HMAC-SHA256
export function signSessionToken(user: UserAccount): string {
  const payload: SessionPayload = {
    id: user.id,
    username: user.username,
    role: user.role || 'analyst',
    email: user.email || null,
    full_name: user.full_name || null,
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS,
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

// Verify signed token and check expiry
export function verifySessionToken(token?: string | null): UserAccount | null {
  if (!token || !token.includes('.')) return null;
  const [encoded, sig] = token.split('.');
  if (!encoded || !sig) return null;

  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8')) as SessionPayload;
    if (!parsed.id || !parsed.username || parsed.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return {
      id: parsed.id,
      username: parsed.username,
      role: parsed.role,
      email: parsed.email,
      full_name: parsed.full_name,
    };
  } catch {
    return null;
  }
}

// Parse cookies from request headers reliably
export function getSessionUser(req: NextApiRequest): UserAccount | null {
  const cookieHeader = req.headers.cookie || '';
  const cookies = cookieHeader.split(';');
  for (const part of cookies) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === COOKIE_NAME) {
      const val = decodeURIComponent(part.slice(idx + 1).trim());
      return verifySessionToken(val);
    }
  }
  return null;
}

// Attach signed session cookie on login/register
export function setSessionCookie(res: NextApiResponse, user: UserAccount): void {
  const token = signSessionToken(user);
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_TTL_SECONDS}`
  );
}

// Clear session cookie on logout
export function clearSessionCookie(res: NextApiResponse): void {
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`
  );
}
