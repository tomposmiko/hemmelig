import { z } from 'zod';
import { usernameSchema } from './shared';

const roleSchema = z.enum(['user', 'admin']);

export const updateUserSchema = z
    .object({
        email: usernameSchema.optional(),
        role: roleSchema.optional(),
    })
    .transform((data) => ({ ...data, username: data.email }));

export const createUserSchema = z
    .object({
        email: usernameSchema,
        // The password policy runs in the route, so the error names the failed rule.
        password: z.string().min(1).max(128),
        name: z.string().trim().min(1).max(100).optional(),
        role: roleSchema.optional(),
    })
    .transform((data) => ({ ...data, username: data.email }));

export const banUserSchema = z.object({
    reason: z.string().trim().max(500).optional(),
    expiresInSeconds: z
        .number()
        .int()
        .min(60)
        .max(10 * 365 * 24 * 60 * 60)
        .optional(),
});

export const setUserPasswordSchema = z.object({
    password: z.string().min(1).max(128),
});
