# Email usernames and authentication policy

All usernames are the account's trimmed, lowercase email address. Registration,
initial setup and admin account creation derive the username on the server.
Updating an email updates its username too. Handles cannot be set independently.
The migration preserves IDs, secrets, passwords and roles; duplicate canonical
emails stop the migration for manual review. Back up the database before upgrading.

| Environment variable                     | Default          | Effect                                                                                                                                           |
| ---------------------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `HEMMELIG_SSO_ONLY`                      | `false`          | Refuse password sign-in and public password signup on the server. Only `true` and `false` are valid.                                             |
| `HEMMELIG_ALLOWED_SSO_PROVIDERS`         | empty            | Comma-separated configured provider IDs. Empty allows every configured provider.                                                                 |
| `HEMMELIG_ALLOWED_EMAIL_DOMAINS`         | database setting | Exact comma-separated email domains for new registrations. Explicit empty value removes this restriction. Subdomains are not implicitly allowed. |
| `HEMMELIG_REQUIRE_INVITE_CODE`           | database setting | `true` requires an invite; `false` permits registration without one.                                                                             |
| `HEMMELIG_REQUIRE_EMAIL_VERIFICATION`    | database setting | Require a provider-verified address for new registrations. SSO-only always requires this, regardless of this setting.                            |
| `HEMMELIG_DISABLE_EMAIL_PASSWORD_SIGNUP` | database setting | Disable public password signup independently of sign-in.                                                                                         |

For example, to allow Google-only registration for one organization:

```dotenv
HEMMELIG_SSO_ONLY=true
HEMMELIG_ALLOWED_SSO_PROVIDERS=google
HEMMELIG_ALLOWED_EMAIL_DOMAINS=example.org
HEMMELIG_REQUIRE_INVITE_CODE=false
```

Configure the Google OAuth client ID and secret separately. SSO-only refuses to
start if no allowed provider is configured. `HEMMELIG_HIDE_PASSWORD_LOGIN` is a
cosmetic option; `?showLogin=true` never overrides enforced SSO-only.
Existing instance registration settings still apply. Explicit environment
overrides lock the corresponding admin settings without enabling managed mode
or resetting unrelated settings. The domain rule applies to registration;
existing accounts, sessions, API keys and admin provisioning are retained.
Requiring invitations does not bypass the invitation check for SSO: instances
without an SSO invite flow must pre-provision users through an administrator.

Before enabling SSO-only, sign in with the existing administrator's password,
link its Google identity while authenticated, and test Google sign-in in another
browser session. Better Auth's protection against automatic linking to an
unverified local account remains enabled. Different email addresses do not
identify the same account and are never automatically merged. SSO-only blocks
self-service email changes; administrators can review and change the address.
Set up a fresh instance with password login available, then link its administrator
before enabling the restriction. Bootstrap permission is local to the setup
request and cannot enable simultaneous public password registration.

Server enforcement uses [Better Auth hooks](https://better-auth.com/docs/concepts/hooks)
and retains its [account-linking protections](https://better-auth.com/docs/concepts/users-accounts#account-linking).

Run `npm run test:auth-policy` after generating the Prisma client. The tests use
temporary SQLite databases and locally signed Google tokens with mocked Google
public keys. They never use real Google credentials or contact production.
