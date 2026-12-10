# Deployment Requirements

This document lists the environment and infrastructure settings that the
security controls of Hemmelig depend on. It is written so that a person or an
automation agent can turn each requirement into configuration management rules,
for example Puppet or Ansible.

Each requirement has:

- **ID**: a stable identifier.
- **Level**: MUST (a security control fails without it) or SHOULD (recommended).
- **Component**: reverse proxy, app env, container/Helm, firewall or automation.
- **Setting**: the exact setting and value.
- **Verify**: a command and the expected result.
- **If missing**: what breaks.

Placeholders: `<PUBLIC_URL>` is the public HTTPS URL, for example
`https://secrets.example.com`. `<PROXY_IP>` is the address that the Hemmelig
process sees as the peer of a proxied connection. `<APP_HOST>` is the host that
runs Hemmelig.

## How the app finds the client IP

`getClientIp` in `api/lib/utils.ts` decides the client IP for rate limiting, IP
restrictions on secrets, analytics and, through the `x-hemmelig-client-ip`
header, for better-auth:

1. The peer address of the TCP socket is the client IP, unless the peer is in
   `HEMMELIG_TRUSTED_PROXIES`.
2. If the peer is a trusted proxy, the app walks `X-Forwarded-For` from right to
   left and returns the first valid IP that is not a trusted proxy. If there is
   none, it uses `X-Real-IP` when that is not a trusted proxy.
3. Forwarded headers from a peer that is not trusted are ignored.

For `/api/auth/*` requests, `api/app.ts` removes any client-supplied
`x-hemmelig-client-ip` header and sets it to the result of `getClientIp`.
`api/auth.ts` configures better-auth to read the client IP only from that
header (`advanced.ipAddress.ipAddressHeaders`), so better-auth's sign-in rate
limit and the IP stored on each session use the same trusted value.

## Requirements

### REQ-PROXY-01: Trusted proxy list matches the proxy's peer address

- **Level**: MUST, when a reverse proxy or load balancer is in front of Hemmelig.
- **Component**: app env
- **Setting**: `HEMMELIG_TRUSTED_PROXIES=<PROXY_IP>`. A comma-separated list of
  IPs or CIDR ranges (`api/config.ts`, `server.trustedProxies`). Use the
  narrowest value: the proxy's own address, not a whole network. With several
  proxies in a chain (for example CDN, then nginx), list every proxy whose
  address can appear as the peer or in `X-Forwarded-For`.
- **Finding `<PROXY_IP>`**: the value is the address the Node process sees, which
  is not always the proxy's own address. With Docker and a published port, it
  is usually the bridge gateway (for example `172.17.0.1`), not `127.0.0.1`.
  To find it, start Hemmelig without `HEMMELIG_TRUSTED_PROXIES`, send one
  request through the proxy, and read the log. The app logs once:
  `WARNING: A request from <peer> carries forwarded client IP headers, but HEMMELIG_TRUSTED_PROXIES is not set.`
  `<peer>` is the value to use.
- **Verify**:
    1. The warning above no longer appears in the logs after a restart and a request through the proxy.
    2. Create a secret restricted to the public IP of a test host `A`:

        ```bash
        curl -s -X POST <PUBLIC_URL>/api/secrets \
          -H 'Content-Type: application/json' \
          -d '{"salt":"deployment-check","secret":{"0":0},"expiresAt":300,"views":1,"ipRange":"<IP_OF_HOST_A>"}'
        ```

        Expected: `201` with `{"id":"...","deleteToken":"..."}`. This needs anonymous
        secret creation and IP restrictions to be allowed on the instance.

    3. From host `A`: `curl -s -o /dev/null -w '%{http_code}\n' <PUBLIC_URL>/api/secrets/<id>/check` prints `200`.
    4. From any other host, the same command prints `403`.

- **If missing**: every client gets the proxy's address. All clients share one
  rate limit (`api/middlewares/ratelimit.ts`), one client can lock out everyone,
  IP restrictions on secrets check the proxy instead of the visitor
  (`api/middlewares/ip-restriction.ts`), and better-auth's sign-in rate limit
  counts all clients as one.
- **Too broad a value**: any host inside the trusted range that can reach the
  app port can set `X-Forwarded-For` to any address and bypass rate limits and IP
  restrictions. See REQ-NET-01.

### REQ-PROXY-02: Proxy sets the client address in X-Forwarded-For and X-Real-IP

- **Level**: MUST
- **Component**: reverse proxy
- **Setting**: the proxy sets `X-Forwarded-For` to the address of the
  connecting client, and `X-Real-IP` to the same address. Overwriting the
  header with the client address is the simplest safe setting. Appending (nginx
  `$proxy_add_x_forwarded_for`) is also handled correctly, because the app reads
  the chain from the right and skips only trusted proxies.
- **Verify**: send a request with a forged header from host `A`:

    ```bash
    curl -s -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-For: 198.51.100.7' \
      <PUBLIC_URL>/api/secrets/<id>/check
    ```

    With the secret from REQ-PROXY-01 step 2, host `A` still gets `200`, and a
    forged value from another host still gets `403`.

- **If missing**: with a trusted proxy that passes the client's header through
  unchanged and adds nothing, the app trusts the client's forged value.

### REQ-PROXY-03: Proxy removes any incoming x-hemmelig-client-ip header

- **Level**: SHOULD (defence in depth; the app already overwrites it).
- **Component**: reverse proxy
- **Setting**: remove or blank the request header `X-Hemmelig-Client-Ip` before
  forwarding (nginx: `proxy_set_header X-Hemmelig-Client-Ip "";`, Traefik:
  `customRequestHeaders` with an empty value).
- **Verify**: `nginx -T 2>/dev/null | grep -i 'x-hemmelig-client-ip'` shows the
  blanking line, or the Traefik middleware shows the empty header.
- **If missing**: no current effect, because `api/app.ts` replaces the header on
  every `/api/auth/*` request. The rule protects against a future code path that
  forwards the request to better-auth without that step.

### REQ-APP-01: Public URLs point to the public HTTPS origin

- **Level**: MUST
- **Component**: app env
- **Setting**:
    - `BETTER_AUTH_URL=<PUBLIC_URL>` (`api/auth.ts`, `baseURL`; default is `http://localhost:3000`).
    - `HEMMELIG_BASE_URL=<PUBLIC_URL>`. Used for OAuth callback URLs
      (`api/routes.ts`, `/config/social-providers`) and secret request links
      (`api/routes/secret-requests.ts`). Without it, both fall back to the
      client's `Origin` header.
    - `BETTER_AUTH_SECRET=<random, 32+ characters>`. Also the signing key for
      file, delete and upload tokens (`api/lib/tokens.ts`). If unset, those
      tokens use a random key that changes on every restart.
- **Verify**:

    ```bash
    curl -s <PUBLIC_URL>/api/config/social-providers
    ```

    `callbackBaseUrl` is `<PUBLIC_URL>/api/auth/callback`, even when the request
    is sent with `-H 'Origin: https://attacker.example'`.

- **If missing**: OAuth callbacks and secret request links can carry an origin
  chosen by the client, and better-auth works with the wrong base URL.

### REQ-APP-02: Trusted origin for CORS and CSRF

- **Level**: SHOULD
- **Component**: app env
- **Setting**: `HEMMELIG_TRUSTED_ORIGIN=<PUBLIC_URL>` (`api/config.ts`,
  `trustedOrigins`). In production (`NODE_ENV=production`) this is the only
  entry. It is the CORS allow-list and the origin list of the CSRF middleware in
  `api/app.ts`.
- **Verify**: sign in through the web UI, then attach a file to a new secret and
  create it. Both work without a `403`.
- **If missing**: the CSRF origin list is empty, so cookie-authenticated
  form-encoded or multipart requests can be rejected.

### REQ-TLS-01: TLS terminates at the proxy, and plain HTTP redirects

- **Level**: MUST
- **Component**: reverse proxy
- **Setting**: the proxy serves `<PUBLIC_URL>` over HTTPS, redirects HTTP to
  HTTPS, and sends `X-Forwarded-Proto: https` to the app. The app sets
  `Strict-Transport-Security` on its responses (`hono/secure-headers` in
  `api/app.ts`). The application code does not read `X-Forwarded-Proto`; set it
  for consistency with other tools behind the same proxy.
- **Verify**:

    ```bash
    curl -sI http://<public host>/ | head -n1          # 301 or 308
    curl -sI <PUBLIC_URL>/ | grep -i strict-transport  # header present
    ```

- **If missing**: session cookies and the encrypted payloads travel in clear
  text. The decryption key stays in the URL fragment, but an attacker on the
  network can change the JavaScript that reads it.

### REQ-NET-01: The app port is reachable only by the proxy

- **Level**: MUST
- **Component**: firewall, container
- **Setting**: Hemmelig listens on port `3000` (`HEMMELIG_PORT`). Bind or
  publish it only on `127.0.0.1` or an internal network that the proxy uses. In
  Docker Compose, use `127.0.0.1:3000:3000` instead of `3000:3000`; the
  repository's `docker-compose.yml` does this by default. Firewall: allow
  inbound TCP 3000 only from the proxy. The Helm chart runs the pod with no
  service-account token and with a restricted security context
  (`podSecurityContext` and `securityContext` in `helm/hemmelig/values.yaml`).
- **Verify**:

    ```bash
    ss -ltn | grep ':3000'                 # on <APP_HOST>: 127.0.0.1:3000 or an internal IP
    curl -m 5 http://<APP_HOST>:3000/api/healthz   # from an outside host: connection fails
    ```

- **If missing**: clients can skip the proxy, its TLS and its header rules. A
  host inside the `HEMMELIG_TRUSTED_PROXIES` range can then forge
  `X-Forwarded-For`.

### REQ-RUN-01: One app process and one replica

- **Level**: MUST
- **Component**: container/Helm
- **Setting**: run exactly one Hemmelig process for one database. Helm:
  `replicaCount: 1` (the chart default). Do not run several containers against
  the same SQLite file.
- **Why**: these controls keep their state in the memory of one process:
    - failed password attempts per secret (`api/lib/password-attempts.ts`),
    - the API rate limiter (`api/middlewares/ratelimit.ts`, memory store),
    - better-auth's sign-in rate limit,
    - the serialized first-run setup (`api/routes/setup.ts`).
- **Verify**: `kubectl get deploy <release>-hemmelig -o jsonpath='{.spec.replicas}'`
  prints `1`, or `docker ps --filter ancestor=hemmeligapp/hemmelig -q | wc -l`
  prints `1`.
- **If missing**: each process counts separately, so the 5-attempt password
  lockout and the rate limits multiply by the number of processes. A restart
  also clears these counters.

### REQ-PROXY-04: Proxy body size and timeouts fit the app limits

- **Level**: SHOULD
- **Component**: reverse proxy
- **Setting**: the proxy's maximum request body must be at least the app's
  largest limit, otherwise valid secrets and files fail at the proxy. The app
  limits (`api/app.ts`, `api/routes/files.ts`) are:
    - `POST /api/secrets`, `POST /api/secret-requests/:id/submit`, `POST /api/files`
      (JSON): `16 × HEMMELIG_MAX_ENCRYPTED_PAYLOAD_SIZE` KiB + 128 KiB. With the
      default `1024`, that is 16.125 MiB.
    - File uploads: `maxSecretSize` KiB (instance setting, default 1024) + 64 KiB.
    - Everything else: 1 MiB.

    Set the proxy limit to the largest of these, rounded up. With the defaults:
    `client_max_body_size 17m;` in nginx. Set the proxy read timeout to at
    least `HEMMELIG_REQUEST_TIMEOUT` (default 15 seconds) plus a margin.

- **Verify**: send a 2 MB JSON body that the app rejects as invalid:

    ```bash
    python3 -c 'print("{\"x\":\"" + "a"*2000000 + "\"}")' > /tmp/big.json
    curl -s -o /dev/null -w '%{http_code}\n' -X POST <PUBLIC_URL>/api/secrets \
      -H 'Content-Type: application/json' --data-binary @/tmp/big.json
    ```

    Expected: `400` from the app. `413` means the proxy limit is too low.

- **If missing**: larger secrets and file attachments fail with `413` at the
  proxy. The nginx default of 1 MiB already blocks secrets of roughly 100 KB,
  because the JSON encoding of the encrypted bytes is several times larger than
  the bytes.

### REQ-AUTO-01: Admin automation uses a signed-in session for credential and policy changes

- **Level**: MUST
- **Component**: automation
- **Setting**: API keys (`Authorization: Bearer hemmelig_...`) are rejected
  with `403` on these routes (`sessionOnly` in `api/middlewares/auth.ts`):

    | Route                        | Purpose                      |
    | ---------------------------- | ---------------------------- |
    | `PUT /api/instance/settings` | Change instance settings     |
    | `POST /api/invites`          | Create an invite code        |
    | `POST /api/user`             | Create a user (admin)        |
    | `PUT /api/user/:id`          | Change username, email, role |
    | `PUT /api/user/:id/password` | Set a user's password        |
    | `PUT /api/account/password`  | Change your own password     |
    | `DELETE /api/account`        | Delete your own account      |
    | `POST /api/api-keys`         | Create an API key            |

    An API key still works for reading settings, listing and deactivating invites,
    listing, banning, unbanning and deleting users, and for secrets, secret
    requests and file uploads.

    For the routes above, automation signs in with better-auth and sends the
    session cookie. Send an `Origin: <PUBLIC_URL>` header on every request that
    carries the cookie. An account with two-factor authentication needs the TOTP
    step as well.

    ```bash
    curl -s -c /tmp/hemmelig.cookies -H 'Origin: <PUBLIC_URL>' -H 'Content-Type: application/json' \
      -d '{"email":"<ADMIN_EMAIL>","password":"<ADMIN_PASSWORD>"}' \
      <PUBLIC_URL>/api/auth/sign-in/email
    curl -s -b /tmp/hemmelig.cookies -H 'Origin: <PUBLIC_URL>' -H 'Content-Type: application/json' \
      -X PUT -d '{"instanceName":"Example"}' <PUBLIC_URL>/api/instance/settings
    ```

    Keep the admin password in the configuration management secret store, and
    delete the cookie file after the run.

- **Verify**: `curl -s -o /dev/null -w '%{http_code}\n' -X PUT -H 'Authorization: Bearer <ADMIN_API_KEY>' -H 'Content-Type: application/json' -d '{}' <PUBLIC_URL>/api/instance/settings`
  prints `403`.
- **If missing**: automation written for API keys fails on these routes.

## Example: nginx

```nginx
server {
    listen 80;
    server_name secrets.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name secrets.example.com;

    ssl_certificate     /etc/ssl/certs/secrets.example.com.pem;
    ssl_certificate_key /etc/ssl/private/secrets.example.com.key;

    # REQ-PROXY-04
    client_max_body_size 17m;
    proxy_read_timeout   30s;

    location / {
        proxy_pass http://127.0.0.1:3000;   # REQ-NET-01

        # REQ-PROXY-02: overwrite with the connecting client's address.
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;   # REQ-TLS-01
        proxy_set_header Host              $host;

        # REQ-PROXY-03
        proxy_set_header X-Hemmelig-Client-Ip "";
    }
}
```

If nginx itself sits behind a CDN or load balancer, configure the `realip`
module (`set_real_ip_from`, `real_ip_header`) for that hop, so that
`$remote_addr` is the visitor and not the CDN.

App environment for this example, with nginx on the same host and Hemmelig
outside Docker: `HEMMELIG_TRUSTED_PROXIES=127.0.0.1`. With Hemmelig in Docker,
use the peer address from the log warning (see REQ-PROXY-01).

## Example: Traefik (Docker labels)

```yaml
services:
    hemmelig:
        image: hemmeligapp/hemmelig:v7
        environment:
            - BETTER_AUTH_URL=https://secrets.example.com
            - HEMMELIG_BASE_URL=https://secrets.example.com
            - HEMMELIG_TRUSTED_ORIGIN=https://secrets.example.com
            # REQ-PROXY-01: the Traefik container's address on the shared network.
            - HEMMELIG_TRUSTED_PROXIES=172.30.0.2
        networks: [proxy]
        # No "ports:" entry, so port 3000 is reachable only on the proxy network (REQ-NET-01).
        labels:
            - traefik.enable=true
            - traefik.http.routers.hemmelig.rule=Host(`secrets.example.com`)
            - traefik.http.routers.hemmelig.entrypoints=websecure
            - traefik.http.routers.hemmelig.tls=true
            - traefik.http.routers.hemmelig.middlewares=hemmelig-headers,hemmelig-body
            - traefik.http.services.hemmelig.loadbalancer.server.port=3000
            # REQ-PROXY-03
            - traefik.http.middlewares.hemmelig-headers.headers.customrequestheaders.X-Hemmelig-Client-Ip=
            # REQ-PROXY-04 (17 MiB)
            - traefik.http.middlewares.hemmelig-body.buffering.maxRequestBodyBytes=17825792

networks:
    proxy:
        external: true
```

Traefik sets `X-Forwarded-For`, `X-Real-IP` and `X-Forwarded-Proto` itself. It
replaces client-supplied forwarded headers unless the client is listed in the
entry point's `forwardedHeaders.trustedIPs`, so leave that list empty or limit
it to an upstream load balancer (REQ-PROXY-02). Redirect HTTP to HTTPS on the
`web` entry point (REQ-TLS-01). Give the Traefik container a fixed address on
the `proxy` network, so that `HEMMELIG_TRUSTED_PROXIES` can name it.

## Machine-readable summary

```yaml
hemmelig_deployment_requirements:
    - id: REQ-PROXY-01
      level: MUST
      component: app_env
      setting:
          {
              env: HEMMELIG_TRUSTED_PROXIES,
              value: '<peer address of the proxy as seen by the app; narrowest IP/CIDR>',
          }
      verify: 'no "HEMMELIG_TRUSTED_PROXIES is not set" warning in logs; IP-restricted secret returns 200 from the allowed host and 403 elsewhere'
      if_missing: 'shared rate limit, IP restrictions check the proxy, sign-in rate limit counts all clients as one'
    - id: REQ-PROXY-02
      level: MUST
      component: reverse_proxy
      setting:
          {
              header: X-Forwarded-For,
              value: '$remote_addr (overwrite) or append',
              also: { header: X-Real-IP, value: '$remote_addr' },
          }
      verify: 'forged X-Forwarded-For does not change the result of the IP-restriction check'
      if_missing: 'a forged client header is trusted'
    - id: REQ-PROXY-03
      level: SHOULD
      component: reverse_proxy
      setting: { header: X-Hemmelig-Client-Ip, value: '' }
      verify: 'nginx -T | grep -i x-hemmelig-client-ip shows the blanking rule'
      if_missing: 'no current effect; defence in depth'
    - id: REQ-APP-01
      level: MUST
      component: app_env
      setting:
          - { env: BETTER_AUTH_URL, value: '<PUBLIC_URL>' }
          - { env: HEMMELIG_BASE_URL, value: '<PUBLIC_URL>' }
          - { env: BETTER_AUTH_SECRET, value: '<random 32+ chars>' }
      verify: 'GET /api/config/social-providers with a foreign Origin returns callbackBaseUrl <PUBLIC_URL>/api/auth/callback'
      if_missing: 'client-chosen origin in OAuth callback and secret request links; tokens invalid after restart'
    - id: REQ-APP-02
      level: SHOULD
      component: app_env
      setting: { env: HEMMELIG_TRUSTED_ORIGIN, value: '<PUBLIC_URL>' }
      verify: 'signed-in file attachment and secret creation succeed without 403'
      if_missing: 'empty CORS/CSRF origin list in production'
    - id: REQ-TLS-01
      level: MUST
      component: reverse_proxy
      setting: { tls: true, http_redirect: true, header: X-Forwarded-Proto, value: https }
      verify: 'HTTP returns 301/308; HTTPS response has Strict-Transport-Security'
      if_missing: 'cookies and payloads in clear text; JavaScript can be modified in transit'
    - id: REQ-NET-01
      level: MUST
      component: [firewall, container]
      setting:
          {
              port: 3000,
              bind: '127.0.0.1 or internal network',
              compose_ports: '127.0.0.1:3000:3000',
          }
      verify: 'ss -ltn shows 127.0.0.1:3000 or internal IP; external curl to :3000 fails'
      if_missing: 'proxy, TLS and header rules can be bypassed'
    - id: REQ-RUN-01
      level: MUST
      component: container_helm
      setting: { replicas: 1, processes_per_database: 1 }
      verify: 'deployment replicas == 1'
      if_missing: 'password lockout and rate limits multiply by the process count'
    - id: REQ-PROXY-04
      level: SHOULD
      component: reverse_proxy
      setting:
          {
              max_body: '>= max(16 * HEMMELIG_MAX_ENCRYPTED_PAYLOAD_SIZE KiB + 128 KiB, maxSecretSize KiB + 64 KiB); default 17m',
              read_timeout: '>= HEMMELIG_REQUEST_TIMEOUT + margin; default 30s',
          }
      verify: '2 MB invalid JSON to POST /api/secrets returns 400, not 413'
      if_missing: 'larger secrets and files fail with 413 at the proxy'
    - id: REQ-AUTO-01
      level: MUST
      component: automation
      setting:
          {
              auth: 'better-auth session cookie + Origin header',
              routes:
                  [
                      'PUT /api/instance/settings',
                      'POST /api/invites',
                      'POST /api/user',
                      'PUT /api/user/:id',
                      'PUT /api/user/:id/password',
                      'PUT /api/account/password',
                      'DELETE /api/account',
                      'POST /api/api-keys',
                  ],
          }
      verify: 'PUT /api/instance/settings with an admin API key returns 403'
      if_missing: 'API-key automation fails on these routes'
```
