/**
 * Limits how many files one user can upload per window. Unattached uploads
 * stay on disk for UPLOAD_TOKEN_TTL_MS, so the window has the same length.
 * The state is kept in memory, which fits the single SQLite server process.
 */
import { UPLOAD_TOKEN_TTL_MS } from './files';

export const MAX_UPLOADS_PER_WINDOW = 50;

/** Entries are pruned when the map grows past this size. */
const PRUNE_THRESHOLD = 1000;

const uploads = new Map<string, number[]>();

const recentUploads = (userId: string, now: number) =>
    (uploads.get(userId) ?? []).filter((time) => now - time < UPLOAD_TOKEN_TTL_MS);

/**
 * Records an upload for the user. Returns false, and records nothing, when the
 * user has reached the limit for the current window.
 */
export const reserveUpload = (userId: string): boolean => {
    const now = Date.now();
    const recent = recentUploads(userId, now);

    if (recent.length >= MAX_UPLOADS_PER_WINDOW) {
        uploads.set(userId, recent);
        return false;
    }

    recent.push(now);
    uploads.set(userId, recent);

    if (uploads.size > PRUNE_THRESHOLD) {
        for (const id of uploads.keys()) {
            if (recentUploads(id, now).length === 0) {
                uploads.delete(id);
            }
        }
    }

    return true;
};
