import { useHemmeligStore } from '../store/hemmeligStore';
import { apiRaw } from './api';

const TRACKED_PATHS = ['/', '/secret'];

/** How long to wait for the public settings before giving up on one page view. */
const SETTINGS_WAIT_MS = 10_000;

/**
 * Resolves with the server's analytics setting from the public settings.
 * Route loaders run in parallel, so the settings can arrive after the page
 * view starts. Resolves false when they do not arrive in time.
 */
const isAnalyticsEnabled = (): Promise<boolean> => {
    const current = useHemmeligStore.getState().settings.analyticsEnabled;
    if (current !== undefined) {
        return Promise.resolve(current);
    }
    return new Promise((resolve) => {
        const timer = setTimeout(() => {
            unsubscribe();
            resolve(false);
        }, SETTINGS_WAIT_MS);
        const unsubscribe = useHemmeligStore.subscribe((state) => {
            const enabled = state.settings.analyticsEnabled;
            if (enabled !== undefined) {
                clearTimeout(timer);
                unsubscribe();
                resolve(enabled);
            }
        });
    });
};

export async function trackPageView(path: string): Promise<void> {
    // Only track specific paths
    const shouldTrack = TRACKED_PATHS.some((trackedPath) => {
        if (trackedPath === '/') {
            return path === '/';
        }
        return path.startsWith(trackedPath);
    });

    if (!shouldTrack) {
        return;
    }

    // The server refuses page views when analytics is off. Skip the request.
    if (!(await isAnalyticsEnabled())) {
        return;
    }

    // Normalize secret paths to just /secret for privacy
    const normalizedPath = path.startsWith('/secret/') ? '/secret' : path;

    try {
        await apiRaw.analytics.track.$post({ json: { path: normalizedPath } });
    } catch {
        // Silently fail - analytics should not affect user experience
    }
}
