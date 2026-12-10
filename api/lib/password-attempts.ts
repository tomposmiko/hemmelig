/**
 * Limits failed password attempts per secret. After MAX_FAILED_PASSWORD_ATTEMPTS
 * failures, the secret is locked for PASSWORD_LOCKOUT_MS. The state is kept in
 * memory, which fits the single SQLite server process. A restart clears it.
 */
export const MAX_FAILED_PASSWORD_ATTEMPTS = 5;
export const PASSWORD_LOCKOUT_MS = 15 * 60 * 1000;

/** Entries are pruned when the map grows past this size. */
const PRUNE_THRESHOLD = 1000;

interface AttemptState {
    failures: number;
    lastFailure: number;
    lockedUntil: number;
}

const attempts = new Map<string, AttemptState>();

const isExpired = (state: AttemptState, now: number) =>
    state.lockedUntil <= now && now - state.lastFailure > PASSWORD_LOCKOUT_MS;

const pruneExpired = (now: number) => {
    for (const [secretId, state] of attempts) {
        if (isExpired(state, now)) {
            attempts.delete(secretId);
        }
    }
};

/**
 * Returns the remaining lockout time in milliseconds, or 0 when the secret is not locked.
 */
export const getPasswordLockout = (secretId: string): number => {
    const state = attempts.get(secretId);
    if (!state) {
        return 0;
    }

    const now = Date.now();
    if (state.lockedUntil > now) {
        return state.lockedUntil - now;
    }

    if (isExpired(state, now)) {
        attempts.delete(secretId);
    }

    return 0;
};

/**
 * Records a failed password attempt and locks the secret when the limit is reached.
 */
export const recordFailedPasswordAttempt = (secretId: string): void => {
    const now = Date.now();
    const state = attempts.get(secretId);
    const failures =
        state && now - state.lastFailure <= PASSWORD_LOCKOUT_MS ? state.failures + 1 : 1;
    const locked = failures >= MAX_FAILED_PASSWORD_ATTEMPTS;

    attempts.set(secretId, {
        failures: locked ? 0 : failures,
        lastFailure: now,
        lockedUntil: locked ? now + PASSWORD_LOCKOUT_MS : 0,
    });

    if (attempts.size > PRUNE_THRESHOLD) {
        pruneExpired(now);
    }
};

/** Clears the failed attempts of a secret after a correct password. */
export const clearFailedPasswordAttempts = (secretId: string): void => {
    attempts.delete(secretId);
};
