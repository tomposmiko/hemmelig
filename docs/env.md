# Environment Variables

Complete reference for all environment variables supported by Hemmelig.

## Required Variables

| Variable             | Description                                              | Default                   |
| -------------------- | -------------------------------------------------------- | ------------------------- |
| `DATABASE_URL`       | SQLite connection string                                 | `file:./data/hemmelig.db` |
| `BETTER_AUTH_SECRET` | Secret key for authentication sessions                   | -                         |
| `BETTER_AUTH_URL`    | Public URL of your instance (for proper cookie handling) | -                         |

## Server Configuration

| Variable                    | Description                                                                               | Default                        |
| --------------------------- | ----------------------------------------------------------------------------------------- | ------------------------------ |
| `NODE_ENV`                  | Environment mode (`production` or `development`)                                          | `development`                  |
| `HEMMELIG_PORT`             | Port the server listens on                                                                | `3000`                         |
| `HEMMELIG_REQUEST_TIMEOUT`  | API request timeout in seconds (zero or negative disables the app timeout)                | `15`                           |
| `HEMMELIG_BASE_URL`         | Public URL of your instance (required for OAuth)                                          | -                              |
| `HEMMELIG_TRUSTED_ORIGIN`   | Additional trusted origin for CORS                                                        | -                              |
| `HEMMELIG_TRUSTED_PROXIES`  | Comma-separated IPs or CIDRs allowed to set forwarded client IP headers                   | -                              |
| `HEMMELIG_SECURITY_CONTACT` | Comma-separated contacts for `/.well-known/security.txt`. An email address gets `mailto:` | GitHub security advisories URL |

When the instance runs behind a reverse proxy or a load balancer, set `HEMMELIG_TRUSTED_PROXIES` to the address or range of the proxy. If it is not set, every client gets the proxy's address. All clients then share one rate limit, and IP restrictions on secrets check the proxy instead of the visitor. The server logs a warning when a request with forwarded headers comes from a private address and no trusted proxy is set.

For every proxy, network and process setting that the security controls depend on, with checks and nginx and Traefik examples, see [Deployment Requirements](./deployment-requirements.md).

## General Settings

| Variable                        | Description                                   | Default |
| ------------------------------- | --------------------------------------------- | ------- |
| `HEMMELIG_INSTANCE_NAME`        | Custom name for your instance                 | -       |
| `HEMMELIG_INSTANCE_DESCRIPTION` | Custom description for your instance          | -       |
| `HEMMELIG_INSTANCE_LOGO`        | Base64-encoded logo image (max 512KB)         | -       |
| `HEMMELIG_ALLOW_REGISTRATION`   | Allow new user registrations (`true`/`false`) | `true`  |

Outside managed mode, a set variable from this table, or `HEMMELIG_ALLOW_PASSWORD_PROTECTION` or `HEMMELIG_ALLOW_IP_RESTRICTION`, overrides the value in the admin dashboard. The dashboard shows these settings as read-only and names the variable. To edit a setting in the dashboard again, unset the variable and restart the instance.

The default max views, the dark-mode logo and the default theme are dashboard settings. In managed mode, set them with `HEMMELIG_DEFAULT_MAX_VIEWS`, `HEMMELIG_INSTANCE_LOGO_DARK` and `HEMMELIG_DEFAULT_THEME`. See [Managed Mode](./managed.md).

## Security Settings

| Variable                                 | Description                                                   | Default |
| ---------------------------------------- | ------------------------------------------------------------- | ------- |
| `HEMMELIG_ALLOW_PASSWORD_PROTECTION`     | Allow password-protected secrets                              | `true`  |
| `HEMMELIG_ALLOW_IP_RESTRICTION`          | Allow IP range restrictions on secrets                        | `true`  |
| `HEMMELIG_ALLOW_FILE_UPLOADS`            | Allow users to attach files to secrets                        | `true`  |
| `HEMMELIG_DISABLE_EMAIL_PASSWORD_SIGNUP` | Disable email/password registration (social login only)       | `false` |
| `HEMMELIG_MAX_ENCRYPTED_PAYLOAD_SIZE`    | Hard ceiling for encrypted payloads in KB (parsed at startup) | `1024`  |

## Analytics

| Variable                         | Description                             | Default         |
| -------------------------------- | --------------------------------------- | --------------- |
| `HEMMELIG_ANALYTICS_ENABLED`     | Enable privacy-focused analytics        | `true`          |
| `HEMMELIG_ANALYTICS_HMAC_SECRET` | HMAC secret for anonymizing visitor IDs | instance secret |

## Social Login Providers

See [Social Login Documentation](./social-login.md) for detailed setup instructions.

### GitHub

| Variable                      | Description                    |
| ----------------------------- | ------------------------------ |
| `HEMMELIG_AUTH_GITHUB_ID`     | GitHub OAuth App Client ID     |
| `HEMMELIG_AUTH_GITHUB_SECRET` | GitHub OAuth App Client Secret |

### Google

| Variable                      | Description                |
| ----------------------------- | -------------------------- |
| `HEMMELIG_AUTH_GOOGLE_ID`     | Google OAuth Client ID     |
| `HEMMELIG_AUTH_GOOGLE_SECRET` | Google OAuth Client Secret |

### Microsoft (Azure AD)

| Variable                            | Description                                         |
| ----------------------------------- | --------------------------------------------------- |
| `HEMMELIG_AUTH_MICROSOFT_ID`        | Microsoft Application (client) ID                   |
| `HEMMELIG_AUTH_MICROSOFT_SECRET`    | Microsoft Client Secret                             |
| `HEMMELIG_AUTH_MICROSOFT_TENANT_ID` | Azure AD Tenant ID (optional, defaults to "common") |

### Discord

| Variable                       | Description                       |
| ------------------------------ | --------------------------------- |
| `HEMMELIG_AUTH_DISCORD_ID`     | Discord Application Client ID     |
| `HEMMELIG_AUTH_DISCORD_SECRET` | Discord Application Client Secret |

### GitLab

| Variable                      | Description               |
| ----------------------------- | ------------------------- |
| `HEMMELIG_AUTH_GITLAB_ID`     | GitLab Application ID     |
| `HEMMELIG_AUTH_GITLAB_SECRET` | GitLab Application Secret |

### Apple

| Variable                     | Description         |
| ---------------------------- | ------------------- |
| `HEMMELIG_AUTH_APPLE_ID`     | Apple Services ID   |
| `HEMMELIG_AUTH_APPLE_SECRET` | Apple Client Secret |

### Twitter/X

| Variable                       | Description                     |
| ------------------------------ | ------------------------------- |
| `HEMMELIG_AUTH_TWITTER_ID`     | Twitter OAuth 2.0 Client ID     |
| `HEMMELIG_AUTH_TWITTER_SECRET` | Twitter OAuth 2.0 Client Secret |

### Generic OAuth

Hemmelig supports any OAuth 2.0 / OpenID Connect provider through generic OAuth configuration.

| Variable                       | Description                                                                                                                                                                                  |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HEMMELIG_AUTH_GENERIC_OAUTH`  | JSON array of generic OAuth provider configurations. See [Social Login docs](./social-login.md) for details.                                                                                 |
| `HEMMELIG_HIDE_PASSWORD_LOGIN` | Hide the username and password form on the login page when a social provider is enabled. `/login?showLogin=true` shows it again. The server still accepts password sign-in. Default: `false` |

**Example**:

```bash
HEMMELIG_AUTH_GENERIC_OAUTH='[{"providerId":"authentik","discoveryUrl":"https://auth.example.com/.well-known/openid-configuration","clientId":"client-id","clientSecret":"secret","scopes":["openid","profile","email"]}]'
```

Supported generic providers include: Authentik, Authelia, Keycloak, Zitadel, Ory Hydra, and any OAuth 2.0 / OIDC-compatible identity provider.

## Authentication policy

Usernames always use the account's normalized email address. SSO-only login,
provider restrictions, registration domains and invitations are independent options.

| Variable                                 | Description                                                                                                                                               |
| ---------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HEMMELIG_SSO_ONLY`                      | Enforce SSO on the server for new sign-ins and public registration. Default: `false`. `showLogin=true` cannot bypass this policy.                         |
| `HEMMELIG_ALLOWED_SSO_PROVIDERS`         | Comma-separated configured provider IDs, including generic OAuth IDs. Default: empty, allowing all configured providers.                                  |
| `HEMMELIG_ALLOWED_EMAIL_DOMAINS`         | Exact comma-separated domains permitted for new accounts. An explicit empty value disables the domain restriction; omission retains the database setting. |
| `HEMMELIG_REQUIRE_INVITE_CODE`           | Require invitations (`true`) or allow registration without them (`false`). Omission retains the database setting.                                         |
| `HEMMELIG_REQUIRE_EMAIL_VERIFICATION`    | Require a provider-verified email for registration. SSO-only always requires this. Omission retains the database setting.                                 |
| `HEMMELIG_DISABLE_EMAIL_PASSWORD_SIGNUP` | Disable public password registration independently of sign-in. Omission retains the database setting.                                                     |

These overrides also work outside managed mode. They do not reset unrelated
settings. See [authentication policy](./auth-policy.md) for examples, migration
behavior and the administrator account-linking steps before enabling SSO-only.

## Example Configuration

### Minimal Setup

```bash
# Required
DATABASE_URL=file:./data/hemmelig.db
BETTER_AUTH_SECRET=your-secret-key-min-32-chars-long
BETTER_AUTH_URL=https://secrets.example.com
```

### Production Setup

```bash
# Required
DATABASE_URL=file:./data/hemmelig.db
BETTER_AUTH_SECRET=your-very-secure-secret-key-here
BETTER_AUTH_URL=https://secrets.example.com

# Server
NODE_ENV=production
HEMMELIG_PORT=3000
HEMMELIG_REQUEST_TIMEOUT=60
HEMMELIG_TRUSTED_ORIGIN=https://secrets.example.com
# Address or range of your reverse proxy, if you use one
HEMMELIG_TRUSTED_PROXIES=10.0.0.0/8

# Instance
HEMMELIG_INSTANCE_NAME=Company Secrets
HEMMELIG_INSTANCE_DESCRIPTION=Secure secret sharing for our team

# Security
HEMMELIG_ENABLE_RATE_LIMITING=true

# Analytics
HEMMELIG_ANALYTICS_ENABLED=true
HEMMELIG_ANALYTICS_HMAC_SECRET=your-analytics-hmac-secret

# Social Login (optional)
HEMMELIG_AUTH_GITHUB_ID=your-github-client-id
HEMMELIG_AUTH_GITHUB_SECRET=your-github-client-secret
```

### Docker Compose Example

```yaml
version: '3.8'

services:
    hemmelig:
        image: hemmelig/hemmelig:latest
        ports:
            - '3000:3000'
        environment:
            - DATABASE_URL=file:/data/hemmelig.db
            - BETTER_AUTH_SECRET=change-this-to-a-secure-secret
            - BETTER_AUTH_URL=https://secrets.example.com
            - NODE_ENV=production
            - HEMMELIG_PORT=3000
            - HEMMELIG_ANALYTICS_ENABLED=true
        volumes:
            - hemmelig_data:/data

volumes:
    hemmelig_data:
```

## Notes

- Boolean values accept `true` or `false` (case-insensitive)
- All `HEMMELIG_AUTH_*` variables require both `_ID` and `_SECRET` to enable a provider
- `BETTER_AUTH_URL` is required when using social login providers
- Generate secure secrets using: `openssl rand -base64 32`
