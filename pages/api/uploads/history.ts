import type { NextApiRequest, NextApiResponse } from 'next';
import { db } from '@/database/db';
import { getSessionUser } from '@/lib/auth';
import { e4ManagementEngine } from '@/engines/e4_storage';

// GET /api/uploads/history — returns logged-in user's historic uploads or one upload detail
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const user = getSessionUser(req);
  if (!user) {
    return res.status(401).json({ detail: 'Authentication required' });
  }

  try {
    await db.initialize();
    const uploadId = req.query.upload_id ? String(req.query.upload_id) : null;

    if (uploadId) {
      const detail = e4ManagementEngine.getUserUploadDetail(uploadId, user.id);
      if (!detail) return res.status(404).json({ detail: 'Upload record not found' });
      return res.status(200).json(detail);
    }

    const uploads = e4ManagementEngine.getUserUploads(user.id);
    return res.status(200).json({ total: uploads.length, items: uploads });
  } catch (err: unknown) {
    return res.status(500).json({ detail: err instanceof Error ? err.message : String(err) });
  }
}
