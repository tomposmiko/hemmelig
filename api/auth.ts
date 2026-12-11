import { betterAuth } from 'better-auth';
import { prismaAdapter } from 'better-auth/adapters/prisma';
import { APIError, createAuthMiddleware } from 'better-auth/api';
import { admin, twoFactor, username } from 'better-auth/plugins';
import { genericOAuth } from 'better-auth/plugins/generic-oauth';
import { AsyncLocalStorage } from 'node:async_hooks';
import config, { type SocialProviderConfig } from './config';
import { authPolicy, emailUsername, isPasswordLogin, isProviderAllowed } from './lib/auth-policy';
import prisma from './lib/db';
import { isEmailDomainAllowed } from './lib/email-domains';
import { resolveSettings } from './lib/settings';
import { validatePassword } from './validations/password';
import { usernameSchema } from './validations/shared';

// Account identifiers always use the canonical email address.
const generateUsernameFromEmail = (email: string): string => {
    return emailUsername(email);
};

// Build better-auth social providers configuration dynamically
const buildBetterAuthSocialProviders = () => {
    const providers = config.getSocialProviders();
    const betterAuthProviders: Record<
        string,
        {
            clientId: string;
            clientSecret: string;
            tenantId?: string;
            issuer?: string;
            mapProfileToUser?: (profile: { email?: string; name?: string }) => { username: string };
        }
    > = {};

    for (const [provider, providerConfig] of Object.entries(providers)) {
        const typedConfig = providerConfig as SocialProviderConfig;
        betterAuthProviders[provider] = {
            clientId: typedConfig.clientId,
            clientSecret: typedConfig.clientSecret,
            ...(typedConfig.tenantId && { tenantId: typedConfig.tenantId }),
            ...(typedConfig.issuer && { issuer: typedConfig.issuer }),
            mapProfileToUser: (profile) => ({
                username: generateUsernameFromEmail(profile.email || profile.name || 'user'),
            }),
        };
    }

    return betterAuthProviders;
};

// The generic OAuth plugin, only when providers are configured. The other
// plugins are listed in the betterAuth call, so their types reach the session
// user (username, role, twoFactorEnabled).
const buildGenericOAuthPlugins = (): ReturnType<typeof genericOAuth>[] => {
    const genericProviders = config.getGenericOAuthProviders();
    if (genericProviders.length === 0) {
        return [];
    }

    return [
        genericOAuth({
            // displayName, label and icon are UI-only fields. Better Auth does not get them.
            // eslint-disable-next-line @typescript-eslint/no-unused-vars
            config: genericProviders.map(({ displayName, label, icon, ...provider }) => ({
                ...provider,
                // Map profile to include username
                mapProfileToUser: (profile: { email?: string | null; name?: string | null }) => ({
                    username: generateUsernameFromEmail(profile.email || profile.name || 'user'),
                }),
            })),
        }),
    ];
};

// Request-local bootstrap permission: concurrent public signups cannot inherit it.
export const bootstrap = new AsyncLocalStorage<boolean>();

// Atomically consume an invite code. The conditional update on `uses` makes
// concurrent signups safe: only one request can claim a given use count.
const consumeInviteCode = async (code: string): Promise<void> => {
    const invite = await prisma.inviteCode.findUnique({ where: { code } });

    if (
        !invite ||
        !invite.isActive ||
        (invite.expiresAt && new Date() > invite.expiresAt) ||
        (invite.maxUses !== null && invite.uses >= invite.maxUses)
    ) {
        throw new APIError('BAD_REQUEST', { message: 'Invalid or expired invite code' });
    }

    const updated = await prisma.inviteCode.updateMany({
        where: { id: invite.id, isActive: true, uses: invite.uses },
        data: { uses: { increment: 1 } },
    });

    if (updated.count === 0) {
        throw new APIError('CONFLICT', {
            message: 'Invite code was used by another registration. Try again.',
        });
    }
};

// The API sets this header from the trusted client IP before it calls the auth
// handler. better-auth reads only this header, so a client cannot choose its
// own IP with X-Forwarded-For.
export const CLIENT_IP_HEADER = 'x-hemmelig-client-ip';

export const auth = betterAuth({
    appName: 'Hemmelig',
    advanced: {
        ipAddress: {
            ipAddressHeaders: [CLIENT_IP_HEADER],
        },
    },
    baseURL: process.env.BETTER_AUTH_URL || 'http://localhost:3000',
    database: prismaAdapter(prisma, {
        provider: 'sqlite',
    }),
    emailAndPassword: {
        enabled: true,
        // Strength rules for new passwords are enforced by the before hook below
        // and by the Zod schemas on the application routes.
        minPasswordLength: 8,
    },
    socialProviders: buildBetterAuthSocialProviders(),
    account: {
        accountLinking: {
            enabled: true,
            trustedProviders: [
                'gitlab',
                'github',
                'google',
                'microsoft',
                'discord',
                'apple',
                'twitter',
                // Add all generic OAuth provider IDs as trusted
                ...config.getGenericOAuthProviders().map((p) => p.providerId),
            ],
        },
    },
    plugins: [
        username({
            maxUsernameLength: 254,
            usernameValidator: (value) => usernameSchema.safeParse(value).success,
            displayUsernameValidator: (value) => usernameSchema.safeParse(value).success,
        }),
        admin(),
        twoFactor(),
        ...buildGenericOAuthPlugins(),
    ],
    trustedOrigins: config.get('trustedOrigins'),
    hooks: {
        before: createAuthMiddleware(async (context) => {
            const { path, body } = context as unknown as {
                path?: string;
                body?: {
                    email?: string;
                    username?: string;
                    password?: string;
                    newPassword?: string;
                    provider?: string;
                    providerId?: string;
                };
            };

            if (
                authPolicy.ssoOnly &&
                (isPasswordLogin(path) ||
                    (path === '/sign-up/email' && bootstrap.getStore() !== true))
            ) {
                throw new APIError('FORBIDDEN', {
                    message: 'Password login and registration are disabled. Use SSO.',
                });
            }
            if (
                (path === '/sign-in/social' || path === '/sign-in/oauth2') &&
                !isProviderAllowed(body?.provider || body?.providerId || '')
            ) {
                throw new APIError('FORBIDDEN', { message: 'This SSO provider is not allowed.' });
            }
            if (path === '/update-user' && body?.username !== undefined) {
                throw new APIError('BAD_REQUEST', {
                    message: 'Username follows the account email. Update the email instead.',
                });
            }
            if (path === '/sign-up/email' && body?.email) {
                context.body.email = emailUsername(body.email);
                context.body.username = emailUsername(body.email);
            }

            if (path === '/sign-up/email') {
                const password = body?.password;

                // Validate password strength for sign-up
                if (password) {
                    const passwordError = validatePassword(password);
                    if (passwordError) {
                        throw new APIError('BAD_REQUEST', { message: passwordError });
                    }
                }

                const settings = await resolveSettings();

                // Check if email/password signup is disabled
                if (settings?.disableEmailPasswordSignup && bootstrap.getStore() !== true) {
                    throw new APIError('FORBIDDEN', {
                        message:
                            'Email/password registration is disabled. Please use social login.',
                    });
                }

                return;
            }

            // Password changes and resets must meet the same strength rules.
            if (path === '/change-password' || path === '/reset-password') {
                if (body?.newPassword) {
                    const passwordError = validatePassword(body.newPassword);
                    if (passwordError) {
                        throw new APIError('BAD_REQUEST', { message: passwordError });
                    }
                }
            }
        }),
    },
    databaseHooks: {
        user: {
            create: {
                before: async (user, context) => {
                    const email = emailUsername(user.email);
                    const data = { ...user, email, username: email, displayUsername: email };
                    // The initial setup may always create the first administrator.
                    if (bootstrap.getStore() === true) {
                        return { data };
                    }

                    // Admin-created users are not self-service registrations.
                    if (context?.path?.startsWith('/admin/')) {
                        return { data };
                    }

                    const settings = await resolveSettings();

                    if (settings?.allowRegistration === false) {
                        throw new APIError('FORBIDDEN', {
                            message: 'Registration is disabled on this instance.',
                        });
                    }

                    // This instance has no email transport. Only an email that an
                    // identity provider already verified can satisfy this setting.
                    if (
                        (authPolicy.ssoOnly || settings?.requireEmailVerification) &&
                        user.emailVerified !== true
                    ) {
                        throw new APIError('FORBIDDEN', {
                            message:
                                'Email verification is required. Register with a provider that verifies your email.',
                        });
                    }

                    if (!isEmailDomainAllowed(String(user.email), settings?.allowedEmailDomains)) {
                        throw new APIError('FORBIDDEN', {
                            message: 'Email domain not allowed',
                        });
                    }

                    if (settings?.requireInviteCode) {
                        const rawCode = context?.body?.inviteCode;
                        const code =
                            typeof rawCode === 'string' ? rawCode.trim().toUpperCase() : '';

                        if (!code) {
                            throw new APIError('BAD_REQUEST', {
                                message: 'Invite code is required',
                            });
                        }

                        await consumeInviteCode(code);
                    }
                    return { data };
                },
                after: async (user, context) => {
                    if (context?.path?.startsWith('/admin/')) {
                        return;
                    }

                    const rawCode = context?.body?.inviteCode;
                    const code = typeof rawCode === 'string' ? rawCode.trim().toUpperCase() : '';

                    if (!code) {
                        return;
                    }

                    try {
                        await prisma.user.update({
                            where: { id: user.id },
                            data: { inviteCodeUsed: code },
                        });
                    } catch (error) {
                        console.error('Failed to record invite code usage:', error);
                    }
                },
            },
            update: {
                before: async (user) => {
                    if (user.email !== undefined) {
                        const email = emailUsername(user.email);
                        return {
                            data: { ...user, email, username: email, displayUsername: email },
                        };
                    }
                    if ('username' in user || 'displayUsername' in user) {
                        throw new APIError('BAD_REQUEST', {
                            message: 'Username follows the account email.',
                        });
                    }
                },
            },
        },
    },
});

// Export enabled social providers for frontend consumption
export const getEnabledSocialProviders = (): string[] => {
    const standardProviders = Object.keys(config.getSocialProviders());
    const genericProviders = config.getGenericOAuthProviders().map((p) => p.providerId);
    return [...standardProviders, ...genericProviders];
};

export interface SocialProviderDetails {
    id: string;
    /** True for providers of the generic OAuth plugin. */
    generic: boolean;
    displayName?: string;
    label?: string;
    icon?: string;
}

/** Returns the enabled providers with the optional button text and icon. */
export const getSocialProviderDetails = (): SocialProviderDetails[] => {
    const standardProviders = Object.keys(config.getSocialProviders()).map((id) => ({
        id,
        generic: false,
    }));
    const genericProviders = config
        .getGenericOAuthProviders()
        .map(({ providerId, displayName, label, icon }) => ({
            id: providerId,
            generic: true,
            ...(displayName && { displayName }),
            ...(label && { label }),
            ...(icon && { icon }),
        }));
    return [...standardProviders, ...genericProviders];
};
