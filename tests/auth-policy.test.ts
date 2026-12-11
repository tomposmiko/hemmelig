import Database from 'better-sqlite3';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';

const mode = process.env.HEMMELIG_POLICY_TEST_WORKER;
if (!mode) {
    for (const policy of ['sso', 'password', 'unrestricted']) {
        test(`authentication policy: ${policy}`, () => {
            execFileSync(process.execPath, ['--import', 'tsx', import.meta.filename], {
                env: { ...process.env, HEMMELIG_POLICY_TEST_WORKER: policy },
                stdio: 'inherit',
            });
        });
    }
    test('email migration preserves accounts and rejects canonical collisions', () => {
        const sql = readFileSync(
            new URL(
                '../prisma/migrations/20261211120000_email_usernames/migration.sql',
                import.meta.url
            ),
            'utf8'
        );
        const db = new Database(':memory:');
        try {
            db.exec(
                'CREATE TABLE user (id TEXT PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE, displayUsername TEXT);'
            );
            db.prepare('INSERT INTO user VALUES (?, ?, ?, ?)').run(
                '1',
                'oldhandle',
                'Member@Example.NET',
                'oldhandle'
            );
            db.exec(sql);
            assert.deepEqual(db.prepare('SELECT * FROM user').get(), {
                id: '1',
                username: 'member@example.net',
                email: 'member@example.net',
                displayUsername: 'member@example.net',
            });
            assert.throws(
                () => db.exec("UPDATE user SET username = 'handle'"),
                /Username must equal/
            );
            assert.throws(
                () => db.exec("INSERT INTO user VALUES ('2','handle','a@b.hu','handle')"),
                /Username must equal/
            );
        } finally {
            db.close();
        }
        const collision = new Database(':memory:');
        try {
            collision.exec(
                "CREATE TABLE user (id TEXT PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE, displayUsername TEXT); INSERT INTO user VALUES ('1','first','Same@example.com','first'),('2','second','same@example.com','second');"
            );
            assert.throws(() => collision.exec(sql), /UNIQUE constraint/);
            collision.exec('ROLLBACK');
            assert.deepEqual(collision.prepare('SELECT username FROM user ORDER BY id').all(), [
                { username: 'first' },
                { username: 'second' },
            ]);
        } finally {
            collision.close();
        }
    });
} else {
    const root = mkdtempSync(join(tmpdir(), 'hemmelig-policy-'));
    const path = join(root, 'test.db');
    const db = new Database(path);
    for (const entry of readdirSync(new URL('../prisma/migrations/', import.meta.url)).sort()) {
        if (entry === 'migration_lock.toml') continue;
        db.exec(
            readFileSync(
                new URL(`../prisma/migrations/${entry}/migration.sql`, import.meta.url),
                'utf8'
            )
        );
    }
    db.close();
    Object.assign(process.env, {
        DATABASE_URL: `file:${path}`,
        BETTER_AUTH_URL: 'http://localhost:3000',
        BETTER_AUTH_SECRET: 'test-only-not-a-production-secret-123456789',
        HEMMELIG_ANALYTICS_ENABLED: 'false',
        HEMMELIG_AUTH_GOOGLE_ID: 'test-client-id',
        HEMMELIG_AUTH_GOOGLE_SECRET: 'test-client-secret',
        HEMMELIG_AUTH_GITHUB_ID: 'test-github-id',
        HEMMELIG_AUTH_GITHUB_SECRET: 'test-github-secret',
        HEMMELIG_SSO_ONLY: String(mode !== 'password'),
        HEMMELIG_ALLOWED_SSO_PROVIDERS: 'google',
        HEMMELIG_ALLOWED_EMAIL_DOMAINS: mode === 'unrestricted' ? '' : 'example.org',
        HEMMELIG_REQUIRE_INVITE_CODE: 'false',
        HEMMELIG_ALLOW_REGISTRATION: 'true',
    });
    const { auth, bootstrap, getEnabledSocialProviders } = await import('../api/auth');
    const { default: prisma } = await import('../api/lib/db');
    const { createUserSchema, updateUserSchema } = await import('../api/validations/user');
    const keys = await generateKeyPair('RS256', { extractable: true });
    const jwk = {
        ...(await exportJWK(keys.publicKey)),
        kid: 'policy-test',
        alg: 'RS256',
        use: 'sig',
    };
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (input) => {
        const url =
            typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
        assert.equal(
            url,
            'https://www.googleapis.com/oauth2/v3/certs',
            'Tests must never access the network'
        );
        return Response.json({ keys: [jwk] });
    };
    after(async () => {
        globalThis.fetch = originalFetch;
        await prisma.$disconnect();
        rmSync(root, { recursive: true, force: true });
    });
    const post = (path: string, body: Record<string, unknown>) =>
        auth.handler(
            new Request(`http://localhost:3000/api/auth${path}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Origin: 'http://localhost:3000' },
                body: JSON.stringify(body),
            })
        );
    const google = async (email: string, verified = true, subject = email) => {
        const token = await new SignJWT({ email, email_verified: verified, name: email })
            .setProtectedHeader({ alg: 'RS256', kid: 'policy-test' })
            .setIssuer('https://accounts.google.com')
            .setAudience('test-client-id')
            .setSubject(subject)
            .setIssuedAt()
            .setExpirationTime('5m')
            .sign(keys.privateKey);
        return post('/sign-in/social', {
            provider: 'google',
            idToken: { token },
            callbackURL: '/dashboard',
        });
    };
    test('provider allowlist is applied on the server', async () => {
        assert.deepEqual(getEnabledSocialProviders(), ['google']);
        assert.equal((await post('/sign-in/social', { provider: 'github' })).status, 403);
        assert.ok(
            [403, 404].includes((await post('/sign-in/oauth2', { providerId: 'github' })).status)
        );
    });
    test('usernames are derived from email, including legacy API inputs', () => {
        assert.equal(
            createUserSchema.parse({
                username: 'oldhandle',
                email: ' USER@EXAMPLE.ORG ',
                password: 'ExamplePassword123!',
            }).username,
            'user@example.org'
        );
        assert.equal(
            updateUserSchema.parse({ username: 'otherhandle', email: ' NEW@EXAMPLE.ORG ' })
                .username,
            'new@example.org'
        );
    });
    test('verified allowed Google registration succeeds without an invitation', async () => {
        const res = await google('member@example.org');
        assert.equal(res.status, 200, await res.clone().text());
        const user = await prisma.user.findFirstOrThrow({ where: { email: 'member@example.org' } });
        assert.equal(user.username, user.email);
        assert.equal(user.displayUsername, user.email);
        assert.equal(user.emailVerified, true);
    });
    test('unverified Google email is rejected for SSO-only registration', async () => {
        if (mode === 'password') return;
        const res = await google('unverified@example.org', false);
        assert.notEqual(res.status, 200);
        assert.equal(await prisma.user.count({ where: { email: 'unverified@example.org' } }), 0);
    });
    test('domain restriction is exact and can be disabled', async () => {
        for (const email of [
            'outside@example.com',
            'spoof@example.org.evil.com',
            'sub@sub.example.org',
        ]) {
            const res = await google(email);
            assert.equal(res.status === 200, mode === 'unrestricted', await res.clone().text());
            assert.equal(
                await prisma.user.count({ where: { email } }),
                mode === 'unrestricted' ? 1 : 0
            );
        }
    });
    test('existing password account can link matching Google email without losing its ID', async () => {
        const created = await bootstrap.run(true, () =>
            auth.api.signUpEmail({
                body: {
                    email: 'existing@example.org',
                    username: 'legacyhandle',
                    name: 'Existing',
                    password: 'ExamplePassword123!',
                },
            })
        );
        // Keep Better Auth's protection against linking an unverified local
        // account. A real user must link while signed in before SSO-only rollout.
        assert.equal((await google('existing@example.org')).status, 401);
        await prisma.user.update({ where: { id: created.user.id }, data: { emailVerified: true } });
        const linked = await google('existing@example.org');
        assert.equal(linked.status, 200, await linked.clone().text());
        const accounts = await prisma.account.findMany({ where: { userId: created.user.id } });
        assert.deepEqual(accounts.map((account) => account.providerId).sort(), [
            'credential',
            'google',
        ]);
        assert.equal((await linked.json()).user.id, created.user.id);
        for (const endpoint of ['/sign-in/email', '/sign-in/username']) {
            const res = await post(endpoint, {
                email: 'existing@example.org',
                username: 'existing@example.org',
                password: 'ExamplePassword123!',
            });
            assert.equal(res.status, mode === 'password' ? 200 : 403, await res.clone().text());
        }
    });
    test('SSO-only blocks direct password signup and bootstrap does not leak to parallel requests', async () => {
        if (mode === 'password') {
            const res = await post('/sign-up/email', {
                email: 'password@example.org',
                username: 'handle',
                name: 'Password',
                password: 'ExamplePassword123!',
            });
            assert.equal(res.status, 200, await res.clone().text());
            assert.equal((await res.json()).user.username, 'password@example.org');
            return;
        }
        let release!: () => void;
        const pending = bootstrap.run(
            true,
            () =>
                new Promise<void>((resolve) => {
                    release = resolve;
                })
        );
        assert.equal(
            (
                await post('/sign-up/email', {
                    email: 'blocked@example.org',
                    name: 'Blocked',
                    password: 'ExamplePassword123!',
                })
            ).status,
            403
        );
        release();
        await pending;
    });
    test('invitation requirement can be enabled independently', async () => {
        const { default: config } = await import('../api/config');
        const security = config.get('security');
        const previous = security.requireInviteCode;
        security.requireInviteCode = true;
        try {
            const res = await google('invited@example.org');
            assert.notEqual(res.status, 200);
            assert.match(await res.text(), /Invite code is required/);
            assert.equal(await prisma.user.count({ where: { email: 'invited@example.org' } }), 0);
        } finally {
            security.requireInviteCode = previous;
        }
    });
}
