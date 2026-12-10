import config from '../config';
import prisma from './db';

const settingsCache = new Map();

/**
 * The defaults of the instance settings in prisma/schema.prisma. They apply
 * until the settings row exists, so that a fresh database enforces the same
 * rate limits and policies as a saved default configuration.
 */
const DEFAULT_INSTANCE_SETTINGS = {
    instanceName: '',
    instanceDescription: '',
    instanceLogo: '',
    instanceLogoDark: '',
    defaultTheme: 'dark',
    allowRegistration: true,
    requireEmailVerification: false,
    defaultSecretExpiration: 72,
    defaultMaxViews: 1,
    maxSecretSize: 1024,
    allowPasswordProtection: true,
    allowIpRestriction: true,
    enableRateLimiting: true,
    rateLimitRequests: 100,
    rateLimitWindow: 60,
    requireInviteCode: false,
    allowedEmailDomains: '',
    requireRegisteredUser: false,
    disableEmailPasswordSignup: false,
    webhookEnabled: false,
    webhookUrl: '',
    webhookSecret: '',
    webhookOnView: true,
    webhookOnBurn: true,
    importantMessage: '',
    metricsEnabled: false,
    metricsSecret: '',
    allowFileUploads: true,
};

/**
 * Gets instance settings, fetching from database if not cached.
 * Use this utility to avoid duplicating the cache-check pattern.
 */
async function getInstanceSettings() {
    let cachedSettings = settingsCache.get('instanceSettings');
    if (!cachedSettings) {
        try {
            cachedSettings = await prisma.instanceSettings.findFirst();
            if (cachedSettings) {
                settingsCache.set('instanceSettings', cachedSettings);
            }
        } catch {
            // Table may not exist yet (fresh database)
            return null;
        }
    }
    return cachedSettings;
}

/**
 * Resolves instance settings from the appropriate source.
 * In managed mode, returns environment-based settings; otherwise fetches from database.
 * Outside managed mode, a set environment override wins over the database value,
 * so that enforcement uses the same values that the settings API shows.
 */
export async function resolveSettings() {
    if (config.isManaged()) {
        return config.getManagedSettings();
    }

    const settings = (await getInstanceSettings()) ?? DEFAULT_INSTANCE_SETTINGS;
    const { values } = config.getEnvironmentOverrides();

    if (Object.keys(values).length === 0) {
        return settings;
    }

    return { ...settings, ...values };
}

/**
 * Updates the cached instance settings.
 * Call this after modifying settings in the database.
 */
export function setCachedInstanceSettings(settings: unknown) {
    settingsCache.set('instanceSettings', settings);
}

export default settingsCache;
