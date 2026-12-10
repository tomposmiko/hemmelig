import { zValidator } from '@hono/zod-validator';
import { Hono } from 'hono';
import { auth } from '../auth';
import prisma from '../lib/db';
import { createDownloadToken, verifyUploadToken } from '../lib/files';
import { compare, compareVerifier } from '../lib/password';
import {
    clearFailedPasswordAttempts,
    getPasswordLockout,
    recordFailedPasswordAttempt,
} from '../lib/password-attempts';
import { buildPaginationMeta } from '../lib/route-utils';
import { resolveSettings } from '../lib/settings';
import { createCreatorDeleteToken, createDeleteToken, verifyDeleteToken } from '../lib/tokens';
import { handleNotFound } from '../lib/utils';
import { sendWebhook } from '../lib/webhook';
import { apiKeyOrAuthMiddleware, optionalApiKeyOrAuthMiddleware } from '../middlewares/auth';
import { ipRestriction } from '../middlewares/ip-restriction';
import {
    createSecretsSchema,
    getSecretSchema,
    processSecretsQueryParams,
    secretsIdParamSchema,
    secretsQuerySchema,
} from '../validations/secrets';

interface SecretCreateData {
    salt: string;
    secret: Uint8Array<ArrayBuffer>;
    title: Uint8Array<ArrayBuffer>;
    password: string | null;
    expiresAt: Date;
    // Null means no view limit. The secret then lives until it expires.
    views?: number | null;
    isBurnable?: boolean;
    ipRange?: string | null;
    files?: { connect: { id: string }[] };
    // A relation connect, like files. Prisma does not accept a plain userId
    // together with a relation field.
    user?: { connect: { id: string } };
}

const app = new Hono<{
    Variables: {
        user: typeof auth.$Infer.Session.user | null;
    };
}>()
    .get('/', apiKeyOrAuthMiddleware, zValidator('query', secretsQuerySchema), async (c) => {
        try {
            const user = c.get('user');
            if (!user) {
                return c.json({ error: 'Unauthorized' }, 401);
            }

            const validatedQuery = c.req.valid('query');
            const options = processSecretsQueryParams(validatedQuery);
            const whereClause = { userId: user.id };

            const [items, total] = await Promise.all([
                prisma.secrets.findMany({
                    where: whereClause,
                    skip: options.skip,
                    take: options.take,
                    orderBy: { createdAt: 'desc' },
                    select: {
                        id: true,
                        createdAt: true,
                        expiresAt: true,
                        views: true,
                        password: true,
                        ipRange: true,
                        isBurnable: true,
                        _count: {
                            select: { files: true },
                        },
                    },
                }),
                prisma.secrets.count({ where: whereClause }),
            ]);

            const formattedItems = items.map((item) => ({
                id: item.id,
                createdAt: item.createdAt,
                expiresAt: item.expiresAt,
                views: item.views,
                isPasswordProtected: !!item.password,
                ipRange: item.ipRange,
                isBurnable: item.isBurnable,
                fileCount: item._count.files,
            }));

            return c.json({
                data: formattedItems,
                meta: buildPaginationMeta(total, options.skip, options.take),
            });
        } catch (error) {
            console.error('Failed to retrieve secrets:', error);
            return c.json(
                {
                    error: 'Failed to retrieve secrets',
                },
                500
            );
        }
    })
    .post(
        '/:id',
        zValidator('param', secretsIdParamSchema),
        zValidator('json', getSecretSchema),
        ipRestriction,
        async (c) => {
            try {
                const { id } = c.req.valid('param');
                const data = c.req.valid('json');

                // Atomically retrieve secret and consume view in a single transaction
                const result = await prisma.$transaction(async (tx) => {
                    // Expired secrets are inaccessible even before the cleanup job runs.
                    const item = await tx.secrets.findFirst({
                        where: { id, expiresAt: { gt: new Date() } },
                        select: {
                            id: true,
                            secret: true,
                            title: true,
                            ipRange: true,
                            views: true,
                            expiresAt: true,
                            createdAt: true,
                            isBurnable: true,
                            password: true,
                            salt: true,
                            files: {
                                select: { id: true, filename: true },
                            },
                        },
                    });

                    if (!item) {
                        return { error: 'Secret not found', status: 404 as const };
                    }

                    // Check if secret has no views remaining (already consumed)
                    if (item.views !== null && item.views <= 0) {
                        return { error: 'Secret not found', status: 404 as const };
                    }

                    // Verify access if the secret is password-protected.
                    // - v2 (derived): compare the client-side verifier. The password and
                    //   encryption key never reach the server.
                    // - legacy: compare the raw password submitted by old clients against
                    //   the stored Argon2 hash.
                    if (item.password) {
                        // Too many wrong passwords lock the secret for a while,
                        // so the password cannot be guessed online.
                        const lockedForMs = getPasswordLockout(id);
                        if (lockedForMs > 0) {
                            return {
                                error: 'Too many failed password attempts. Try again later.',
                                status: 429 as const,
                                retryAfter: Math.ceil(lockedForMs / 1000),
                            };
                        }

                        // v2 (password only) and v3 (link key and password)
                        // both store a client-side verifier after the prefix.
                        const isDerived =
                            item.password.startsWith('v2:') || item.password.startsWith('v3:');
                        const isValid = isDerived
                            ? !!data.passwordVerifier &&
                              compareVerifier(data.passwordVerifier, item.password.slice(3))
                            : !!data.password && (await compare(data.password, item.password));

                        if (!isValid) {
                            recordFailedPasswordAttempt(id);
                            return { error: 'Invalid password', status: 401 as const };
                        }

                        clearFailedPasswordAttempts(id);
                    }

                    // A secret with null views has no view limit and lives until it
                    // expires, so a reveal does not consume a view.
                    let newViews: number | null = null;

                    if (item.views !== null) {
                        // Consume one view with a conditional update. The update applies
                        // only while views remain, so two concurrent reveals cannot both
                        // use the last view, whatever isolation the database gives the
                        // transaction. The secret stays in the database because files
                        // may still need a download. The cleanup job deletes secrets
                        // with no views left.
                        const consumed = await tx.secrets.updateMany({
                            where: { id, views: { gt: 0 } },
                            data: { views: { decrement: 1 } },
                        });

                        if (consumed.count === 0) {
                            return { error: 'Secret not found', status: 404 as const };
                        }

                        const remaining = await tx.secrets.findUnique({
                            where: { id },
                            select: { views: true },
                        });
                        newViews = remaining?.views ?? 0;
                    }

                    const burned = item.isBurnable === true && newViews !== null && newViews <= 0;

                    // The webhook is sent after the transaction commits, so it
                    // never reports a view that was rolled back.
                    const webhook = {
                        event: burned ? ('secret.burned' as const) : ('secret.viewed' as const),
                        data: {
                            secretId: id,
                            hasPassword: !!item.password,
                            hasIpRestriction: !!item.ipRange,
                            ...(!burned && newViews !== null && { viewsRemaining: newViews }),
                        },
                    };

                    // eslint-disable-next-line @typescript-eslint/no-unused-vars
                    const { password: _password, ...itemWithoutPassword } = item;
                    return {
                        webhook,
                        ...itemWithoutPassword,
                        views: newViews,
                        burned,
                        // Lets the viewer delete the secret after reading it, when
                        // that takes nothing from other viewers: the secret burns
                        // after the last view, or this reveal used the last view.
                        deleteToken:
                            item.isBurnable === true || newViews === 0
                                ? createDeleteToken(id)
                                : null,
                        files: item.files.map((file) => ({
                            id: file.id,
                            filename: file.filename,
                            token: createDownloadToken(id, file.id),
                        })),
                    };
                });

                if ('error' in result) {
                    if ('retryAfter' in result) {
                        c.header('Retry-After', String(result.retryAfter));
                    }
                    return c.json({ error: result.error }, result.status);
                }

                const { webhook, ...secret } = result;
                sendWebhook(webhook.event, webhook.data);

                return c.json(secret);
            } catch (error) {
                console.error(`Failed to retrieve item ${c.req.param('id')}:`, error);
                return c.json(
                    {
                        error: 'Failed to retrieve item',
                    },
                    500
                );
            }
        }
    )
    .get('/:id/check', zValidator('param', secretsIdParamSchema), ipRestriction, async (c) => {
        try {
            const { id } = c.req.valid('param');

            const item = await prisma.secrets.findFirst({
                where: { id, expiresAt: { gt: new Date() } },
                select: {
                    id: true,
                    views: true,
                    title: true,
                    password: true,
                    salt: true,
                },
            });

            if (!item) {
                return c.json({ error: 'Secret not found' }, 404);
            }

            // Check if secret has no views remaining (already consumed)
            if (item.views !== null && item.views <= 0) {
                return c.json({ error: 'Secret not found' }, 404);
            }

            const passwordScheme = item.password
                ? item.password.startsWith('v3:')
                    ? 'combined'
                    : item.password.startsWith('v2:')
                      ? 'derived'
                      : 'legacy'
                : null;

            return c.json({
                views: item.views,
                title: item.title,
                isPasswordProtected: !!item.password,
                passwordScheme,
                // The salt is required to derive the verifier before retrieval.
                ...(passwordScheme === 'derived' || passwordScheme === 'combined'
                    ? { salt: item.salt }
                    : {}),
            });
        } catch (error) {
            console.error(`Failed to check secret ${c.req.param('id')}:`, error);
            return c.json(
                {
                    error: 'Failed to check secret',
                },
                500
            );
        }
    })
    .post(
        '/',
        optionalApiKeyOrAuthMiddleware,
        zValidator('json', createSecretsSchema),
        async (c) => {
            try {
                const user = c.get('user');

                // Check if only registered users can create secrets
                const settings = await resolveSettings();
                if (settings?.requireRegisteredUser && !user) {
                    return c.json({ error: 'Only registered users can create secrets' }, 401);
                }

                const validatedData = c.req.valid('json');

                // Enforce dynamic maxSecretSize from instance settings (in KB)
                const maxSizeKB = settings?.maxSecretSize ?? 1024;
                const maxSizeBytes = maxSizeKB * 1024;
                if (validatedData.secret.length > maxSizeBytes) {
                    return c.json({ error: `Secret exceeds maximum size of ${maxSizeKB} KB` }, 413);
                }

                const {
                    expiresAt,
                    password,
                    passwordVerifier,
                    keyScheme,
                    fileIds,
                    files: attachedFiles,
                    salt,
                    title,
                    ...rest
                } = validatedData;

                // Reject raw passwords so they never reach the server. Clients must
                // derive a verifier and send that instead.
                if (password) {
                    return c.json(
                        {
                            error: 'Plaintext passwords are no longer accepted. Update your client to send a password verifier.',
                        },
                        400
                    );
                }

                // The UI hides disabled options, but API clients can still send
                // them, so the instance policy is enforced here as well.
                if (passwordVerifier && settings?.allowPasswordProtection === false) {
                    return c.json(
                        { error: 'Password protection is disabled on this instance.' },
                        403
                    );
                }

                if (keyScheme && !passwordVerifier) {
                    return c.json({ error: 'keyScheme requires a password verifier.' }, 400);
                }

                if (rest.ipRange && settings?.allowIpRestriction === false) {
                    return c.json({ error: 'IP restriction is disabled on this instance.' }, 403);
                }

                // Deprecated unsigned attachments are rejected so clients upgrade.
                if (fileIds && fileIds.length > 0) {
                    return c.json(
                        {
                            error: 'Deprecated fileIds field. Update your client to attach signed files.',
                        },
                        400
                    );
                }

                // Attachments require the upload capability token issued at upload time.
                if (attachedFiles) {
                    for (const file of attachedFiles) {
                        if (!verifyUploadToken(file.id, user?.id ?? null, file.token)) {
                            return c.json({ error: 'Invalid file attachment token' }, 400);
                        }
                    }
                }

                const data: SecretCreateData = {
                    ...rest,
                    salt,
                    // Title is required by the database, default to empty Uint8Array if not provided
                    title: title ?? new Uint8Array(0),
                    // v3 marks a key derived from the link key and the password,
                    // v2 a key derived from the password alone.
                    password: passwordVerifier
                        ? `${keyScheme === 'combined' ? 'v3' : 'v2'}:${passwordVerifier}`
                        : null,
                    expiresAt: new Date(Date.now() + expiresAt * 1000),
                    ...(attachedFiles && {
                        files: { connect: attachedFiles.map((file) => ({ id: file.id })) },
                    }),
                };

                if (user) {
                    data.user = { connect: { id: user.id } };
                }

                const item = await prisma.secrets.create({ data });

                // The creator gets a delete token, so the creator can burn the
                // secret before anyone reveals it.
                return c.json(
                    {
                        id: item.id,
                        deleteToken: createCreatorDeleteToken(item.id, item.expiresAt),
                    },
                    201
                );
            } catch (error: unknown) {
                console.error('Failed to create secrets:', error);

                if (
                    error &&
                    typeof error === 'object' &&
                    'code' in error &&
                    error.code === 'P2002'
                ) {
                    const prismaError = error as { meta?: { target?: string } };
                    return c.json(
                        {
                            error: 'Could not create secrets',
                            details: prismaError.meta?.target,
                        },
                        409
                    );
                }

                return c.json(
                    {
                        error: 'Failed to create secret',
                    },
                    500
                );
            }
        }
    )
    .delete(
        '/:id',
        optionalApiKeyOrAuthMiddleware,
        zValidator('param', secretsIdParamSchema),
        async (c) => {
            try {
                const { id } = c.req.valid('param');
                const deleteToken = c.req.header('x-hemmelig-delete-token');

                // An identifier alone cannot destroy a secret. Deletion needs a
                // delete token (from creation or from a successful reveal), or the
                // owner of the secret, signed in or with an API key.
                const hasValidToken = !!deleteToken && verifyDeleteToken(id, deleteToken);

                if (!hasValidToken) {
                    const user = c.get('user');
                    const owner = user
                        ? await prisma.secrets.findUnique({
                              where: { id },
                              select: { userId: true },
                          })
                        : null;

                    // The same response for a missing secret and a foreign secret,
                    // so the route does not show which identifiers exist.
                    if (!user || !owner || owner.userId !== user.id) {
                        return c.json(
                            { error: 'A delete token or the owner of the secret is required' },
                            403
                        );
                    }
                }

                // Use transaction to prevent race conditions
                const secret = await prisma.$transaction(async (tx) => {
                    // Get secret info before deleting for webhook
                    const secretData = await tx.secrets.findUnique({
                        where: { id },
                        select: { id: true, password: true, ipRange: true },
                    });

                    await tx.secrets.delete({ where: { id } });

                    return secretData;
                });

                // Send webhook for manually burned secret
                if (secret) {
                    sendWebhook('secret.burned', {
                        secretId: id,
                        hasPassword: !!secret.password,
                        hasIpRestriction: !!secret.ipRange,
                    });
                }

                return c.json({
                    success: true,
                    message: 'Secret deleted successfully',
                });
            } catch (error) {
                console.error(`Failed to delete secret ${c.req.param('id')}:`, error);
                return handleNotFound(error as Error & { code?: string }, c);
            }
        }
    );

export default app;
