import { z } from 'zod';

/** One canonical identifier, shared by registration and account management. */
export const emailUsername = (email: string): string =>
    z.string().email().max(254).parse(email.trim().toLowerCase());

export const readAuthPolicy = (env: NodeJS.ProcessEnv) => ({
    ssoOnly:
        z.enum(['true', 'false']).parse(env.HEMMELIG_SSO_ONLY?.toLowerCase() ?? 'false') === 'true',
    providers: (env.HEMMELIG_ALLOWED_SSO_PROVIDERS ?? '')
        .split(',')
        .map((provider) => provider.trim().toLowerCase())
        .filter(Boolean),
});

export const authPolicy = readAuthPolicy(process.env);

export const isProviderAllowed = (provider: string) =>
    authPolicy.providers.length === 0 || authPolicy.providers.includes(provider);

export const isPasswordLogin = (path: string | undefined) =>
    path === '/sign-in/email' || path === '/sign-in/username';
