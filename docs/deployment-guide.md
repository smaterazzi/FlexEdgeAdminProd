# FlexEdgeAdmin — Deployment Guide

Three deployment options depending on your infrastructure. All three deliver the same product; pick the one that fits your setup.

| Option | Best for | nginx/TLS | Complexity |
| ------ | -------- | --------- | ---------- |
| [1. Standalone](#option-1--standalone-install-no-docker) | Dedicated VM, no Docker | Managed by you (nginx + certbot on host) | Medium |
| [2. Docker + nginx](#option-2--standalone-docker-with-nginx) | Single-purpose VPS | Handled by compose (nginx + certbot containers) | Low |
| [3. Coolify / Traefik](#option-3--docker-behind-coolify--traefik) | Multi-website host | Handled by Coolify automatically | Low |

---

## Prerequisites (all options)

- Ubuntu 22.04+ / Debian 12+ server with SSH access
- A domain name pointed at the server's public IP (optional for dev)
- A Microsoft Entra ID (Azure AD) App Registration — see [Azure AD setup](#azure-ad-setup)
- Your Forcepoint SMC server URL and at least one API key

---

## Azure AD Setup

Works the same for all three deployment options.

**Automated (recommended):**

```bash
./scripts/azure-setup.sh --domain admin.yourcompany.com
```

This creates the App Registration, enables ID tokens, creates a client secret, adds `openid`/`email`/`profile` permissions, grants admin consent, and writes `.env`. Requires Azure CLI (`az login`) and Application Administrator role.

**Manual** (when the script cannot be used):

1. Azure Portal → Entra ID → App Registrations → New Registration, name "FlexEdgeAdmin".
2. Redirect URIs: `https://your-domain/auth/callback` **and** `https://your-domain/logged-out` (for local development the `http://localhost:8088/...` pair). The second one is where Microsoft sends the browser back after sign-out.
3. Authentication → enable **ID tokens**.
4. Certificates & Secrets → create a Client Secret (shown only once).
5. API Permissions → add Microsoft Graph delegated `openid`, `email`, `profile` → Grant admin consent.
6. Copy the Tenant ID, Client ID and Client Secret into `.env`.

The resulting `.env` must contain `FLASK_SECRET_KEY`, `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`.

---

## Local accounts (users without Azure AD)

Optional, off by default. The first administrator always signs in with Azure AD.

1. As Super Admin open **Admin → Users → Local accounts** (`/admin/local-auth`).
2. Fill in the mail server for the codes, save, and use **Send me a test e-mail**. Without working e-mail nobody with a local account can sign in.
3. Turn on **Allow sign-in with e-mail and password**. Leave **Anyone can register** off to accept only people you add or invite; when on, you can limit it to some e-mail domains.

**Invite someone:** Users → Invite Operator (or Add User) → *Signs in with: E-mail + password + code*. They get an e-mail with the registration link and have access as soon as they confirm the code.

**Someone registered on their own:** Super Admins get an e-mail, and Users shows *waiting for access*. Use **Invite Operator** with the same address for Operator access. On the user's edit page, tick the Domain and pick the **Role in Domain** (Operator, Domain Admin or Global Admin). You can give only roles below your own; the *Global role (legacy)* field does not grant anything inside a Domain.

Set `PUBLIC_URL` so the invitation link is always right. If clients on a private network can reach the app port without the reverse proxy, set `TRUSTED_PROXIES` to the proxy's address, or they can dodge the per-IP limits. Keep `FLASK_SECRET_KEY` set: codes and sessions depend on it.

| Problem | Check |
| ------- | ----- |
| No code arrives | Spam folder; `/logs?feature=auth` for `local.mail_failed`; the test e-mail button |
| "If … can be used here" but no e-mail | The address may not register: not invited, domain not allowed, or deactivated |
| "Too many attempts" | 15 minutes for passwords, up to 1 hour (24 for the daily cap) for codes |
| Person moves to Azure AD | Super Admin: edit the user → *Signs in with: Microsoft* |

## Data layout (all options)

Everything FlexEdgeAdmin stores lives under **one data root**, `DATA_DIR` (Application Portal spec §4.3; resolver: `shared/paths.py`):

| Path | Contents |
| ---- | -------- |
| `$DATA_DIR/config/` (= `CONFIG_DIR`) | `flexedge.db`, `encryption.key`, `.tls_api_token`, `.dhcp_api_token`, `oui.json`, `logs/` (scan debug logs), `sginfo/`, `imported-certs/`, `letsencrypt{,-work,-logs,-webroot}/`, optional `users.json` / `tenants.json` |
| `$DATA_DIR/projects/` | Migration projects (manifests + uploaded FortiGate `.conf` files) |
| `$DATA_DIR/agents/` | Remote-agent registry (`agents.json`) + restart mirror |

| Where | `DATA_DIR` | Config dir |
| ----- | ---------- | ---------- |
| Docker image (options 2 and 3) | `/app/data` (set by the `Dockerfile`) | `/app/data/config` — the volume that was mounted at `/config` before |
| Standalone (option 1) | `/var/lib/flexedge` | `/etc/flexedge` (`CONFIG_DIR`) |
| Source checkout / `restart.sh` | `./data` in the repo | `./data/config` — or `./config` when that folder already holds `flexedge.db` / `encryption.key` (legacy dev checkouts keep working) |

Every specific override still wins: `DATABASE_URL`, `ENCRYPTION_KEY_FILE`, `CERTBOT_*`, `FEA_SCAN_LOG_DIR`, `FEA_OUI_DB_PATH`, `FLEXEDGE_SGINFO_DIR`, `FEA_PFX_DIR`, `FLEXEDGE_PROJECTS_DIR`, `FLEXEDGE_AGENTS_DIR`, `USERS_CONFIG`, `TENANTS_CONFIG`. Inside the new image, a stale `/config/...` value left in an old `.env` is mapped onto `/app/data/config` (one warning in the log) because `/config` is no longer mounted.

The container runs as **uid 10001** (`appuser`), listens on **`$PORT`** (default 8088) and answers **`GET /health`** (public): `{"status": "healthy", "app": "flexedge-admin", "version": ..., "git_sha": ...}` — 200 when the database answers, 503 otherwise. `/version` is unchanged.

---

## Option 1 — Standalone install (no Docker)

Native Python install behind the system's nginx. Best when Docker isn't an option or you prefer native services.

### What the installer does

1. Installs Python 3.12, nginx, certbot
2. Creates a `flexedge` system user (no login, no home)
3. Installs code to `/opt/flexedge/`, creates a venv, installs dependencies
4. Creates `/etc/flexedge/.env` with a generated Flask secret, `CONFIG_DIR=/etc/flexedge` and `DATA_DIR=/var/lib/flexedge`
5. Creates a systemd service (`flexedge.service`) binding gunicorn to `127.0.0.1:8088`
6. Writes nginx site config proxying to gunicorn
7. Enables and starts both services

### Steps

```bash
# 1. Clone the production repo
git clone https://github.com/smaterazzi/FlexEdgeAdminProd.git /opt/flexedge-src
cd /opt/flexedge-src

# 2. Run the installer (requires sudo)
sudo ./scripts/install-standalone.sh --domain admin.yourcompany.com

# 3. Configure Azure AD — either via the automation script:
./scripts/azure-setup.sh --domain admin.yourcompany.com
# then copy AZURE_* values from ./.env into /etc/flexedge/.env

# 4. Restart the service to pick up credentials
sudo systemctl restart flexedge.service

# 5. Obtain TLS certificate
sudo certbot --nginx -d admin.yourcompany.com

# 6. Open https://admin.yourcompany.com → setup wizard
```

### Service management

```bash
sudo systemctl status flexedge          # check status
sudo systemctl restart flexedge         # restart after .env changes
sudo journalctl -u flexedge -f          # follow logs
sudo nano /etc/flexedge/.env            # edit config
```

### File layout

| Path | Purpose |
| ---- | ------- |
| `/opt/flexedge/` | Application code, venv, templates |
| `/etc/flexedge/.env` | Environment variables (chmod 640, owned by `flexedge`) |
| `/etc/flexedge/flexedge.db` | SQLite database (auto-created on first run) |
| `/etc/flexedge/encryption.key` | Fernet encryption key (auto-generated) |
| `/etc/flexedge/letsencrypt*/`, `.tls_api_token`, ... | Everything else of the config dir (see [Data layout](#data-layout-all-options)) |
| `/var/lib/flexedge/` | Data root: `projects/` (migration projects), `agents/` (remote-agent registry) |
| `/etc/systemd/system/flexedge.service` | systemd unit |
| `/etc/nginx/sites-available/flexedge` | nginx site config |

### Updating

```bash
cd /opt/flexedge-src
git pull
sudo ./scripts/install-standalone.sh    # idempotent — preserves /etc/flexedge/
sudo systemctl restart flexedge
```

### Uninstalling

```bash
sudo systemctl disable --now flexedge
sudo rm /etc/systemd/system/flexedge.service
sudo rm /etc/nginx/sites-enabled/flexedge /etc/nginx/sites-available/flexedge
sudo systemctl reload nginx
sudo rm -rf /opt/flexedge
# Keep /etc/flexedge/ if you want to preserve the DB + key for later restore
sudo userdel flexedge
```

---

## Option 2 — Standalone Docker with nginx

Single-purpose server where you run the full stack via docker compose. nginx + certbot are containerised alongside the app.

### Steps

```bash
# 1. Clone the production repo
git clone https://github.com/smaterazzi/FlexEdgeAdminProd.git /opt/flexedge-admin
cd /opt/flexedge-admin

# 2. Automated setup (installs Docker, configures Azure, starts everything)
./deploy.sh

# Or manually:
cp config/.env.example .env
./scripts/azure-setup.sh
make prod
```

### Production stack

- `flexedge-init` — one-shot: chowns `/app/data` (your `./config`, `./data/projects`, `./data/agents`) to uid 10001, then exits
- `flexedge-web` — gunicorn + Flask on internal port 8088, non-root (uid 10001), healthcheck on `/health`
- `nginx` — reverse proxy with TLS termination (ports 80, 443)
- `certbot` — auto-renews Let's Encrypt certificates every 12h

### First-time TLS setup

```bash
docker compose -f docker/docker-compose.yml -f docker/docker-compose.prod.yml \
  run --rm certbot certonly --webroot -w /var/www/certbot \
  -d admin.yourcompany.com --email admin@yourcompany.com \
  --agree-tos --non-interactive

docker compose -f docker/docker-compose.yml -f docker/docker-compose.prod.yml restart nginx
```

### Updating

```bash
cd /opt/flexedge-admin
git pull
./deploy.sh --update
```

### Local development

For local development on a workstation, skip nginx/TLS and run in foreground with live logs:

```bash
./deploy.sh --dev     # or: make dev
```

Same guided bootstrap as production (Docker check, `.env` creation, optional `azure-setup.sh`), then `docker compose up --build` attached — Ctrl+C to stop. Access the app at `http://localhost:8088`.

The dev compose bind-mounts the repo's `./config` at `/app/data/config` (it was `/config`) and `./data/projects`, `./data/agents` as before — your existing database and key are used as is. On a Linux workstation the `flexedge-init` step makes those folders owned by uid 10001; edit them with `sudo` afterwards (Docker Desktop on macOS / Windows hides the ownership change). An old `.env` that still says `DATABASE_URL=sqlite:////config/flexedge.db` keeps working (mapped with a warning) — delete those two path lines.

Without Docker, `./restart.sh -p 8088` runs the same gunicorn command from the repo (venv: `~/.venvs/flexedgeadmin`, else `./venv`) and writes `.pid`; it reads `./.env` as plain `KEY=VALUE`.

For CI or background use, `./deploy.sh --no-tls` runs the same stack detached.

### Uninstalling

```bash
./deploy.sh --uninstall         # stop containers, keep data
./deploy.sh --uninstall --purge # also delete DB, key, images (irreversible)
```

---

## Option 3 — Docker behind Coolify / Traefik

Best for multi-website hosts. Coolify (a self-hosted Heroku alternative) uses Traefik under the hood and automates TLS, routing, and deployments across many apps on one server.

### 3a. Install Coolify on your server (one-time)

SSH to a fresh Ubuntu 22.04+ VPS and run:

```bash
curl -fsSL https://cdn.coollabs.io/coolify/install.sh | sudo bash
```

The installer sets up Docker, Traefik, the Coolify dashboard, and a persistent database. After ~2 minutes, it prints a URL like `http://<your-server-ip>:8000` — open it and create the root admin account.

### 3b. Configure a server in Coolify

1. Coolify dashboard → **Servers** → **Add a Server**
2. If running on the same server as Coolify itself, use the default `localhost` server
3. Otherwise, add a remote server via SSH key

### 3c. Deploy FlexEdgeAdmin

1. **New Resource** → **Docker Compose Empty** (or **Public Repository**)

2. Choose **Public Repository**:
   - **Repository URL**: `https://github.com/smaterazzi/FlexEdgeAdminProd.git`
   - **Branch**: `main`
   - **Base Directory**: `/`
   - **Docker Compose Location**: `/docker/docker-compose.coolify.yml`

3. Click **Save** → Coolify parses the compose file

4. In the **Environment Variables** tab, set:

   ```
   FLASK_SECRET_KEY=<generate: python3 -c "import secrets; print(secrets.token_hex(32))">
   AZURE_TENANT_ID=<from Entra ID>
   AZURE_CLIENT_ID=<from App Registration>
   AZURE_CLIENT_SECRET=<from Certificates & Secrets>
   APP_TITLE=FlexEdgeAdmin
   ```

5. In the **Domains** field (under General), set your FQDN:

   ```
   https://admin.yourcompany.com
   ```

   Coolify automatically:
   - Generates Traefik labels on the container
   - Requests a Let's Encrypt certificate
   - Configures HTTP→HTTPS redirect
   - Routes traffic to the container's port 8088

6. In the **Storages** tab, confirm the three persistent volumes are present:
   - `flexedge-config` → mounted at `/app/data/config` (DB + encryption key + certbot state; was `/config` before the DATA_DIR layout)
   - `flexedge-data` → mounted at `/app/data/projects` (migration data)
   - `flexedge-agents` → mounted at `/app/data/agents` (remote-agent registry)

   The stack also runs `flexedge-init` — a one-shot container (same image, root) that chowns `/app/data` to uid 10001 and exits. Seeing it as *exited (0)* is expected. Health check path: `/health`.

7. Click **Deploy** — Coolify pulls the repo, builds the image, starts the container, and provisions TLS

8. **Important Azure AD step**: before users can log in, set the redirect URIs in your App Registration to `https://admin.yourcompany.com/auth/callback` **and** `https://admin.yourcompany.com/logged-out` (if not already configured by `azure-setup.sh --domain`). The second one is the `post_logout_redirect_uri` — without it, Logout still ends the Microsoft session but the browser stays on Microsoft's "you're signed out" page instead of returning to FlexEdgeAdmin.

### 3d. First-run setup

1. Open `https://admin.yourcompany.com`
2. Log in with Azure AD → setup wizard creates the first admin
3. Admin Portal (`/admin/`) → add tenants, API keys, users

### 3e. How new releases reach your customers

The release pipeline has two stages:

**Stage 1 — Publisher (you):**

```bash
# On your dev machine, when you're ready to publish:
./scripts/pack-release.sh --message "v2.1.1 — bug fix"
```

This runs the leak scan, stamps `.version.json` into the release with version + commit + build date, then commits and pushes to [github.com/smaterazzi/FlexEdgeAdminProd](https://github.com/smaterazzi/FlexEdgeAdminProd).

**Stage 2 — Customer Coolify pulls the update:**

Two ways, both fine:

- **Manual** — customer clicks **Redeploy** in the app view in Coolify. Coolify pulls the latest commit from the public repo, rebuilds the Docker image, starts a new container. The sidebar then shows the new version.
- **Automatic (webhook)** — customer enables *"Automatic Deployment"* in the app's Coolify **General** settings, then adds the Coolify-provided webhook URL as a GitHub webhook on the public repo. Every push to `FlexEdgeAdminProd` triggers an immediate redeploy. You can combine this with deploy-on-branch if you want a "staging" vs "main" split.

### Verifying your customers are on the latest version

**Automated (recommended)** — pass `--verify <URL>` to `pack-release.sh` and it polls the customer's `/version` endpoint after pushing until the new commit shows up:

```bash
# Single customer
./scripts/pack-release.sh --verify https://admin.customer1.com

# Multiple customers in one run
./scripts/pack-release.sh \
    --message "v2.1.1 — urgent fix" \
    --verify https://admin.customerA.com \
    --verify https://admin.customerB.com

# Increase timeout per URL (default is 30 seconds)
./scripts/pack-release.sh --verify-timeout 120 --verify https://admin.customer.com
```

The script polls each URL every 10 seconds. When the `/version` endpoint's `commit` matches the commit you just pushed, it's flagged **OK**. If it never matches within the timeout, it's flagged **FAIL** with the last-seen version for debugging. Summary example:

```
    Customer verification:
      OK   https://admin.customerA.com  →  v2.1.1 (abc1234)
      FAIL https://admin.customerB.com  →  stuck on v2.1.0 (004c724)
```

**Manual** — if you don't want the script to wait:

```bash
# What you just published:
grep -m1 -o '## \[[^]]*\]' CHANGELOG.md   # → ## [2.1.1]
git rev-parse --short HEAD                 # → abc1234

# What a customer's server reports:
curl -s https://customer.example.com/version | jq
```

If the customer's `commit` doesn't match what you pushed, the update hasn't landed yet:

- Their Coolify app hasn't been redeployed yet — tell them to click **Redeploy** (or enable auto-deploy)
- They're pinned to a specific branch/tag in their Coolify config — check the app's *Git Source* settings
- Their image cache is stale — in Coolify, use **Rebuild** (not just Redeploy) to force a fresh `docker build`

### 3f. Updating

- **Automatic**: In Coolify, enable **Auto Deploy** and set a webhook on the GitHub repo → every push triggers a new build
- **Manual**: Coolify dashboard → the app → click **Redeploy**

### 3g. Backup

- The `flexedge-config` volume (mounted at `/app/data/config`) contains both the database and the encryption key — back this up regularly
- Coolify → **Backups** tab → enable automated backups or configure S3 target

### Why this compose file has no nginx

`docker-compose.coolify.yml` intentionally omits nginx and certbot because:

- Coolify runs Traefik on ports 80/443 for *all* apps on the host — only one reverse proxy allowed
- Coolify injects Traefik routing labels automatically when you set the Domain
- TLS certificates are managed by Traefik's ACME provider, shared across all your apps

If you try to use `docker-compose.prod.yml` (which has nginx) with Coolify, port 80/443 will conflict with Traefik.

---

## Upgrading an existing deployment (DATA_DIR layout / non-root image)

The release that introduced the [data layout](#data-layout-all-options) changes **where the container mounts its data**, **who the process runs as** and **how the port is chosen**. No data is moved or converted and the database schema is unchanged — but read this once before the first upgrade.

### What changes

| | Before | After |
| - | ------ | ----- |
| Config volume / `./config` mounted at | `/config` | `/app/data/config` |
| Projects, agents | `/app/data/projects`, `/app/data/agents` | unchanged |
| Process user | root | `appuser`, uid 10001 |
| Image | `docker/Dockerfile` | `Dockerfile` at the repo root |
| Container port | hard-coded 8088 | `$PORT` (default 8088) |
| Health check | `GET /login` | `GET /health` (public, JSON; `/version` unchanged) |
| Path env defaults | `DATABASE_URL=sqlite:////config/flexedge.db` etc. baked into the image | derived from `DATA_DIR=/app/data`; an old `/config/...` value is mapped onto `/app/data/config` with a warning |

**What the init service does.** Every compose file now starts `flexedge-init` first: the same image, run as root, `chown -R 10001:10001 /app/data`, then it exits. `flexedge-web` starts only after it exits successfully (`depends_on: condition: service_completed_successfully`). That is what makes volumes written by the old root-run image writable for uid 10001 — no manual step. It runs on every `up` and is idempotent.

**Safety net.** If the app finds a database at the legacy `/config/flexedge.db` but none in `/app/data/config` (a custom compose file that still mounts the volume at `/config`), it **refuses to start** and logs the fix (mount it at `/app/data/config`, or set `CONFIG_DIR=/config`) instead of creating a fresh, empty database and encryption key.

### Before you start (all options)

1. Admin Portal → **Backup** → download the ZIP (database + encryption key + certbot state + projects + agent registry). Keep a copy of `.env` too.
2. Note the current build: `curl -s https://<your-host>/version`.

### Upgrade — Option 1 (Standalone)

```bash
cd /opt/flexedge-src && git pull
sudo ./scripts/install-standalone.sh   # appends CONFIG_DIR=/etc/flexedge + DATA_DIR=/var/lib/flexedge
                                       # to /etc/flexedge/.env, adds /var/lib/flexedge to the unit's
                                       # ReadWritePaths, switches gunicorn to -w 1 --threads 32
curl -fsS http://127.0.0.1:8088/health   # → {"status":"healthy","app":"flexedge-admin",...}
```

The database and key stay in `/etc/flexedge` (the existing `DATABASE_URL` / `ENCRYPTION_KEY_FILE` lines keep pointing there); certbot state, tokens and archives now land in `/etc/flexedge` too (`CONFIG_DIR`) — before, they defaulted to paths the hardened unit could not write. Migration projects now live in `/var/lib/flexedge/projects/`. **Rollback:** `git checkout <previous commit>` and re-run the installer; older builds ignore the extra `.env` lines (migration projects created meanwhile stay in `/var/lib/flexedge/projects`, which the old unit does not use).

### Upgrade — Option 2 (Docker + nginx)

```bash
cd /opt/flexedge-admin && git pull
./deploy.sh --update            # builds the root Dockerfile; flexedge-init chowns ./config + ./data
docker compose -f docker/docker-compose.yml -f docker/docker-compose.prod.yml ps   # init: exited (0); web: healthy
curl -fsS https://<your-host>/health && curl -s https://<your-host>/version
```

Your host folders (`./config`, `./data/projects`, `./data/agents`) are the same; only the mount point inside the container moved. They become owned by uid 10001 on the host — use `sudo` to edit them by hand. Delete the `DATABASE_URL=` / `ENCRYPTION_KEY_FILE=` lines from `.env` (they still work, with a warning). If you maintain your **own** compose file, change `./config:/config` to `./config:/app/data/config` and add the init service (copy it from `docker/docker-compose.yml`). If you set `CERTBOT_LIVE_DIR=/etc/letsencrypt/live`, the private keys there must be readable by uid 10001. **Rollback:** `git checkout <previous commit> && ./deploy.sh --update` — the old image runs as root and mounts `./config` at `/config` again; the ownership change does not bother it.

### Upgrade — Option 3 (Coolify)

1. Take the backup above (and/or a Coolify volume backup).
2. **Redeploy** (or let auto-deploy pick up the push). Coolify rebuilds from the root `Dockerfile`; the same three named volumes are remounted (`flexedge-config` at `/app/data/config`); `flexedge-init` runs once and exits.
3. Check: the app view shows `flexedge-web` healthy (and `flexedge-init` exited (0) — expected); `curl -fsS https://<your-host>/health`; `curl -s https://<your-host>/version` shows the new commit.
4. If you had added `DATABASE_URL` / `ENCRYPTION_KEY_FILE` in the Coolify environment variables, remove them (they still work, with a warning). In the app settings you may set **Health check path** = `/health`.

**Rollback:** in Coolify redeploy the previous commit (Deployments → older deployment → Redeploy, or pin the commit SHA). The volumes are untouched; the old image runs as root and mounts `flexedge-config` at `/config` again.

---

## CLI Usage via Docker (options 2 & 3)

```bash
# In standalone Docker:
docker compose -f docker/docker-compose.yml exec flexedge-web \
  python /app/cli/connect.py --tenant prod --api-key YOUR_KEY

# In Coolify — use the "Terminal" button in the app's UI, or:
docker exec -it flexedge-admin python /app/cli/connect.py --tenant prod --api-key YOUR_KEY
```

For Option 1 (standalone), CLI tools run natively:

```bash
sudo -u flexedge /opt/flexedge/cli/smc.sh --tenant prod connect
```

---

## Backup & Restore

### Critical files

| File | Purpose | Without it |
| ---- | ------- | ---------- |
| `flexedge.db` | SQLite database | All admin config lost |
| `encryption.key` | Fernet encryption key | API keys become unreadable |
| `.env` | Azure AD credentials, Flask secret | Must be recreated manually |
| `data/projects/` | Migration project manifests + uploaded FortiGate `.conf` files | In-flight migrations lost (audit V1, 2026-05-29 — included in `/admin/backup` since LE.5.a) |
| `<config dir>/letsencrypt/` | Certbot state: account keys, lineages (live/archive), renewal config | Operator must re-register at LE AND re-issue every cert (LE.5.a, 2026-05-29 — included in `/admin/backup`) |

### Location by deployment

| Option | Path |
| ------ | ---- |
| Standalone | `/etc/flexedge/` + `/var/lib/flexedge/projects/` + `/var/lib/flexedge/agents/` |
| Docker + nginx | `<project>/config/` + `<project>/data/projects/` + `<project>/data/agents/` (bind-mounted to `/app/data/config/`, `/app/data/projects/`, `/app/data/agents/` in the container) |
| Coolify | Persistent volumes `flexedge-config` (`/app/data/config`), `flexedge-data` (`/app/data/projects`), `flexedge-agents` (`/app/data/agents`) |

### Backup methods

- **Admin Portal → Backup** (LE.5.a, 2026-05-29): downloads a ZIP with `flexedge.db` + `encryption.key` + the full `<config dir>/letsencrypt/` tree (accounts / live / archive / renewal) + `data/projects/` + the remote-agent registry. Restore is reissue-free for LE certs and preserves in-flight migrations. `.env` is the only critical file NOT in the ZIP (it contains operator-supplied secrets like Azure AD credentials — re-create from `config/.env.example` after restore).
- **Manual**: copy `flexedge.db`, `encryption.key`, `.env`, `<config dir>/letsencrypt/`, AND `data/projects/` from the location above to secure storage.
- **Coolify**: use the built-in backup feature with S3 target; make sure the `flexedge-data` volume AND the `flexedge-config` volume (which holds `letsencrypt/`) are in the backup set.

### Restore

Place `flexedge.db`, `encryption.key`, `.env`, `<config dir>/letsencrypt/`, and `data/projects/` in the correct location, then restart (in Docker the init service re-owns restored files to uid 10001 on the next `up`). All tenants, users, API keys, LE certs (no re-issuance needed), and in-flight migration projects are restored.

Without `encryption.key`, API keys stored in the database are permanently irrecoverable. This is by design.

### Retention sweeps (cron — audit M9, 2026-06-11)

Log and scan-history retention normally runs as a *lazy sweep* on page
load — fine for actively used deployments, but tables grow unbounded if
nobody opens the relevant pages. One cron entry covers everything:

```bash
# Weekly, Sunday 03:30 — sweeps dhcp_activity_logs, dhcp_deployments,
# platform_logs (90-day retention) AND the engine scan-history
# retention rule (mode/value as configured at /engines/scans;
# starred scans are always kept):
30 3 * * 0  docker compose -f /opt/flexedge/docker/docker-compose.yml exec -T flexedge-web \
    python /app/cli/sweep_dhcp_logs.py --retention 90 --quiet
```

Pass `--skip-scan-history` to sweep only logs, or `--domain <slug>` for
a single Domain. Output is JSON on stdout (suppressed with `--quiet`
on success); non-zero exit status on failure so cron mail catches it.

---

## Local verification without Azure AD (audit V3, 2026-05-29)

Sometimes you need to drive authenticated routes from a shell — to verify a fix, reproduce a bug, or smoke-test before a deploy — and standing up a full Entra ID app registration for every local checkout is overkill. The **dev auth bypass** synthesises a session for a configured email address, letting `curl` / `httpie` / Flask test client reach every `@login_required` route without OIDC.

### Activation (dev only)

Set **both** of these env vars before starting the app:

```bash
export FLASK_DEBUG=1
export FEA_DEV_AUTH_BYPASS_EMAIL=verify@example.com   # any email
```

The two-key gate is intentional. A single env var would be too easy to leave on in a Coolify config; requiring `FLASK_DEBUG=1` ties activation to the same flag that already disables `SESSION_COOKIE_SECURE` and other dev affordances.

When active, the boot log shows a banner:

```text
═════════════════════════════════════════════════════════════
  DEV AUTH BYPASS IS ACTIVE — Entra ID login is SKIPPED.
  Every request becomes user=verify@example.com.
  Set both FLASK_DEBUG=0 AND unset FEA_DEV_AUTH_BYPASS_EMAIL
  to disable. NEVER ship a production image with this on.
═════════════════════════════════════════════════════════════
```

The bypass also disables the setup wizard — `/setup` returns HTTP 503 with a flash explaining why. Bootstrap a real Super Admin via genuine Entra ID first, **then** turn the bypass on for verification work.

### Production guards

1. The Docker image ships with `FLASK_DEBUG=0`; the bypass cannot activate.
2. The `FEA_DEV_AUTH_BYPASS_EMAIL` env var is not in `.env.example` and not documented in the production deployment paths.
3. Every authenticated request emits a `WARNING` log line naming the bypass email and the route — accidental activation in production would show up in audit logs immediately.
4. The setup wizard refuses to run while the bypass is active, so a bypassed login cannot become Super Admin.

### Companion: CSRF for `curl` POST flows

The web UI sends a CSRF token in every form via the `<meta name="csrf-token">` injection in `base.html`. For shell-driven POSTs (where extracting the token is friction), the test client typically sets `app.config['WTF_CSRF_ENABLED'] = False`. There is no env-var equivalent today; if `curl`-driven POST verification becomes common, file a follow-up to wire a `FEA_DEV_DISABLE_CSRF=1` flag gated by the same `FLASK_DEBUG=1` check.

---

## Remote agents

Remote agents are customer-side Python
processes that **dial out** to FlexEdgeAdmin; nothing inbound is ever opened on
the customer's side. Four things the deployment must provide:

1. **A public origin agents can dial.** Set `PUBLIC_URL=https://admin.example.com`
   in `.env` (or the Coolify environment). It is baked into the installer
   one-liner and the agents' self-update URL. If unset, the Portal derives it
   from `X-Forwarded-Proto` / `X-Forwarded-Host` — correct behind nginx
   (option 2) and Traefik (option 3) as shipped, wrong on a bare `make dev`
   where it would say `http://localhost:8088`.
2. **Long-poll friendly reverse proxy.** `GET /agent/poll` holds the
   connection up to 20 s. The shipped [docker/nginx.conf](../docker/nginx.conf)
   has `proxy_read_timeout 1h` (needed for the browser terminal anyway);
   Coolify/Traefik defaults are fine. Do not add an aggressive idle timeout
   in front of `/agent/*`.
3. **Persistence of `/app/data/agents/`.** The agent registry (`agents.json`
   — names, key *hashes*, device bindings) and the restart mirror
   (`agent_pool_state.json`) live there. The shipped compose files mount it:
   `../data/agents:/app/data/agents` (Docker + nginx) and the
   `flexedge-agents` volume (Coolify). **Upgrading an existing deployment:**
   pull the new compose file and redeploy — the mount is new, so agents
   enrolled before it existed (none, if you are upgrading from a release
   without agents) would have lived in the container layer. Losing the
   mount means every agent must be re-enrolled. `/admin/backup` includes
   `agents.json` (as `data/agents/agents.json`), so restoring a backup keeps
   agents authenticating; Factory Reset revokes and removes every agent.
4. **`/agent/*` reachable without authentication.** These routes authenticate
   the *machine* (`X-Agent-Key` + `X-Agent-Device`) and are deliberately
   outside the session + CSRF layer. `POST /agent/enroll`, `GET /agent/script`,
   `/agent/version`, `/agent/install.sh`, `/agent/install.ps1` are public by design (the agent file
   is open source; the enrollment token is the credential). Any auth
   middleware or WAF rule in front of FlexEdge must let `/agent/*` through.

5. **NetSight reachability (only if you use Switches).** The Site Engine is
   queried either from the FlexEdge host itself or from an agent inside the
   customer LAN. Declare which networks the host reaches under
   *Admin → Agents → Settings*; anything else needs an agent whose
   *reachable networks* cover it. A pinned certificate fingerprint is
   mandatory on the NetSight connection (*Admin → NetSight*).

Everything else (`/admin/agents`, `/api/agents*`) is Super Admin behind the
normal Azure AD session. gunicorn runs `--threads 32` because each online
agent parks one worker thread during its long-poll; `-w 1` stays mandatory.

### Installing an agent on Windows

> **Not yet verified on a real Windows machine.** The installer was written
> from documentation. Its download, check, enrollment, update and stop paths
> were run on macOS with PowerShell 7; the scheduled-task and folder-permission
> steps were not. Use a Linux or macOS machine when one is available, and
> report how the first Windows run goes.

**You need:** Windows 10 / Server 2016 or later and outbound HTTPS to the
Portal. Nothing to install by hand: the installer checks the rest.

| Requirement | What the installer does |
| ----------- | ----------------------- |
| The Portal is reachable | Checked first. If not, it says so and stops; nothing is installed and the token stays usable |
| Python 3.9 or later | Found on its own, also when it is not on `PATH`. **If missing, installed for that user** (no administrator rights): with `winget` when the machine has it, otherwise the official Python 3.14 installer from python.org, which is run only if it is byte for byte the known release |
| OpenSSH client 8.4 or later | Needed **only for switch queries** (NetSight works without). Not installed automatically; the installer tells you at the end if it is missing or too old, with the command to add it |

To install Python yourself instead, set `$env:AGENT_NO_AUTO_INSTALL='1';` in
front of the line, and use one of:

- <https://www.python.org/downloads/windows/> — tick *Add python.exe to PATH*
- `winget install -e --id Python.Python.3.14 --scope user`

For a newer OpenSSH client (administrator PowerShell): `winget install -e --id
Microsoft.OpenSSH.Preview`, or <https://github.com/PowerShell/Win32-OpenSSH/releases>;
then restart the agent's task.

1. In the Portal: *Admin → Agents → New agent*. The token page shows a
   **Windows** box with one line. The token is shown once, works once and
   expires after 15 minutes.
2. On the Windows machine, signed in as the user that will run the agent,
   paste that line into PowerShell. It looks like this:

   ```powershell
   [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; $env:AGENT_SERVER_URL='https://admin.example.com'; $env:AGENT_ENROLL_TOKEN='et_...'; $env:AGENT_NAME='site-a-win'; irm 'https://admin.example.com/agent/install.ps1' | iex
   ```

3. In the Portal the agent shows **online** within about 20 seconds. Use its
   **Ping** button to check it answers.

**When the agent runs.** By default it starts when that user logs on. For a
server nobody logs on to, open PowerShell with *Run as administrator* and put
`$env:AGENT_AT_STARTUP='1';` in front of the line: the agent then starts when
Windows boots, under the same account, with no stored password. Without
administrator rights that option refuses before the token is used.

**What the installer does.**

- Installs into `%USERPROFILE%\remote-agent`: `remote_agent.py`, `agent.env`
  (settings, never the key) and `agent.log`. The key goes to
  `%USERPROFILE%\.remote-agent\key-<name>`.
- Makes both folders accessible only to that user, SYSTEM and Administrators,
  and **stops before downloading anything or using the token** if it cannot.
- Registers and starts the scheduled task `remote-agent-<name>`.

**Give the agent its own folder.** The install folder may contain only the
agent's files. Any other file, a subfolder or a link stops the install — so
do not point `AGENT_HOME` at a folder that holds anything else.

| If | Then |
| -- | ---- |
| "cannot reach …" | The machine cannot open the Portal's address: check the address, DNS, proxy / firewall, and that the Portal's certificate is trusted on this machine. Run the same line again afterwards |
| "Python 3.9 or later not found" | The automatic install did not work (the lines above it say why). Install Python with one of the two ways above, open a new PowerShell, run the line again (same token if still within 15 minutes) |
| "could not set up the scheduled task" | The agent is enrolled but not scheduled. Run the installer again from an administrator PowerShell with a **new** token (agent row → *enroll-token*), or start it by hand with the command it printed |
| "enrollment failed" | The token expired or was already used: issue a new one |
| "must hold only the agent" / "is a folder, a link or belongs to another account" | Remove the named item, or set `$env:AGENT_HOME` to an empty folder |
| Agent never shows online | Read `%USERPROFILE%\remote-agent\agent.log` and `agent-supervisor.log` |

**Manage it** (PowerShell): `Get-ScheduledTaskInfo -TaskName remote-agent-<name>`,
`Stop-ScheduledTask` / `Start-ScheduledTask -TaskName remote-agent-<name>`.
Stopping ends the agent at once; a task it was running is retried once by the
Portal. **Remove it:** `Unregister-ScheduledTask -TaskName remote-agent-<name>
-Confirm:$false`, delete the two folders, then delete the agent in the Portal.

**Differences from macOS / Linux.** The key is a file protected by folder
permissions, not kept in a system key store. Switch queries over SSH need
OpenSSH 8.4 or later on the Windows machine. After an automatic update the
agent restarts itself; you should then see one `pythonw.exe` and one
`python.exe` for it, not more.

**First run — please check and report:** the task is created without
administrator rights (logon mode); the agent shows online and answers Ping;
no console window appears; with `AGENT_AT_STARTUP=1` it comes back after a
reboot with nobody logged on.

## TLS Manager — certbot integration

The TLS Manager feature (`/tls/*`, admin-only) automates TLS certificate deployment onto Forcepoint NGFW engines. It can either:

- Read certbot-managed certificates from `${CERTBOT_LIVE_DIR}` (default `<config dir>/letsencrypt/live`) — the **legacy flow**, where you run certbot yourself (on the host or as a sidecar) and FEA discovers what's there; OR
- Drive certbot itself via the built-in **Let's Encrypt CRUD** UI at `/tls/letsencrypt/*` (Roadmap item 5, landed 2026-05-11) — operator submits a request through the web UI, FEA's queue runner spawns `certbot certonly` against `<config dir>/letsencrypt/`, and the resulting lineage is picked up by the same TLS deploy pipeline.

Both flows share the same `ManagedCertificate` table; you can mix them on the same deployment.

### Let's Encrypt CRUD setup (recommended for new deployments)

The FEA Docker image bundles `certbot` and runs it under the unprivileged gunicorn user. To avoid the "Read-only file system: `/etc/letsencrypt/.certbot.lock`" failure mode, **certbot is redirected to `<config dir>/letsencrypt/` and siblings** (`/app/data/config/...` in the image) — all subdirectories of the persisted config volume that's already in `docker/docker-compose.yml`:

| Env var | Default | What lives here |
| ------- | ------- | --------------- |
| `CERTBOT_CONFIG_DIR` | `<config dir>/letsencrypt` | Account keys, cert lineage (`live/`, `archive/`, `renewal/`) |
| `CERTBOT_WORK_DIR` | `<config dir>/letsencrypt-work` | Transient state during issuance |
| `CERTBOT_LOGS_DIR` | `<config dir>/letsencrypt-logs` | Per-run certbot logs |
| `CERTBOT_WEBROOT` | `<config dir>/letsencrypt-webroot` | HTTP-01 challenge files; FEA's Flask app serves them at `/.well-known/acme-challenge/<token>` |
| `CERTBOT_LIVE_DIR` | `${CERTBOT_CONFIG_DIR}/live` | Where the TLS Manager's `certbot_reader` scans for trackable certs |

All five paths are env-overridable from `.env`. The defaults Just Work for the standard Docker deployment because the config dir (`/app/data/config`) is already mounted writable for the container user.

**HTTP-01 challenge proxy.** Let's Encrypt's validation servers fetch `http://<your-fqdn>/.well-known/acme-challenge/<token>` during issuance. nginx/Traefik in front of FEA MUST forward this path to FEA's gunicorn (the path lives on FEA's Flask app — see `acme_challenge_bp` in [webapp/letsencrypt_manager.py](../webapp/letsencrypt_manager.py)). For nginx, add this `location` block before any catch-all:

```nginx
location /.well-known/acme-challenge/ {
    proxy_pass http://flexedge-web:8088;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

For Traefik, the default `PathPrefix(`/`)` rule already covers the path — no extra config needed.

**Operator flow.** Open `/tls/letsencrypt`, accept the LE TOS in the one-shot account wizard, configure the per-FEA-Domain glob allowlist on `/tls/letsencrypt/patterns` (e.g. `*.prod.example.com`), then click **New cert**. Domain Admin or higher with the `letsencrypt` bypass feature gets instant issuance via a watcher card; otherwise the request goes through the standard change-management queue at `/changes/`. On success the cert appears in **TLS Manager → Certificates** ready to deploy.

**DNS-01 wildcards (LE.4, landed 2026-05-29).** For certificates covering `*.example.com`, select **DNS-01 (manual)** on the request form. FEA opens an ACME order via the `acme` Python library (not a certbot subprocess), displays the required `_acme-challenge.example.com` TXT record with Copy buttons and a DNS-propagation pre-check, and waits for you to click **I've published — continue**. FEA then answers the challenge and finalises the order. Renewal on DNS-01 certs is always operator-initiated (the LE.3 lazy-sweep scheduler skips them); click **Force renew** on the cert detail page when the cert approaches expiry.

> **Note on `is_staging`:** The ACME account's staging/production toggle is **Super Admin only**. Flipping it affects every Domain's cert operations across the entire deployment — Domain Admins see it read-only.

**Renewal scheduler (LE.3, landed 2026-05-29).** FEA includes a lazy-sweep renewal scheduler. Every visit to `/tls/letsencrypt` checks whether a sweep is due (once per hour, configurable). Any active HTTP-01 cert with `next_renewal_after ≤ now + 7 days` is automatically enqueued for `cert_renew`. You no longer need to install the certbot deploy-hook for HTTP-01 certs — FEA drives the entire renewal cycle. The deploy-hook path is retained as a legacy fallback for operators who prefer host-cron management.

**Revoke UI (LE.5.b, landed 2026-05-29).** The cert detail page carries a **Revoke at LE** button (distinct from "Stop tracking"). Revocation publishes the cert's serial to Let's Encrypt's CRL/OCSP responders so that browsers and engines checking revocation stop trusting it immediately. A reason picker (RFC 5280 subset) and an optional *"Also stop tracking in FEA after revoke"* checkbox are presented in a modal. The chain fires inside the queue handler after a successful certbot revoke, avoiding any ORM race with the async worker.

### Legacy / external certbot integration

If you'd rather run certbot yourself (on the host, as a sidecar container, or via an existing managed-certs pipeline) and just have FEA discover the output, set `CERTBOT_LIVE_DIR` in `.env` to point at your existing lineage directory (typically `/etc/letsencrypt/live`) and ensure the FEA container can read it.

#### Workflow

1. **Issue certificates with certbot** for each service behind a firewall (see per-deployment-option setup below)
2. **Track** — open **TLS Manager → Certificates**; discovered certificates can be tracked with one click
3. **Deploy** — **TLS Manager → Deploy**: pick the tracked certificate, a tenant (from Admin Portal), an API key, a target engine, then fill the service name + public/private IPv4
4. **Execute** — the pipeline imports the cert as a `TLSServerCredential`, creates `{service}-PublicIPv4` / `{service}-PrivateIPv4` host objects, assigns the credential to the engine's TLS inspection, creates an HTTPS access rule with deep inspection + file filtering + decryption in section `Service {name} - TLS Protection`, and uploads the policy
5. **Auto-renewal** — wire the deploy-hook (below) so every certbot renewal re-runs the full pipeline automatically

#### Certbot setup per deployment option

#### Option 1 — Standalone

Certbot is already installed on the host (used for the webapp's own TLS). The `/etc/letsencrypt` directory is directly accessible to the Python process. Set `CERTBOT_LIVE_DIR=/etc/letsencrypt/live` in `/etc/flexedge/.env`.

No extra configuration needed. Issue a certificate for each service you want to protect:

```bash
sudo certbot certonly --standalone -d service1.yourcompany.com
sudo certbot certonly --standalone -d service2.yourcompany.com
```

They appear automatically in **TLS Manager → Certificates**.

#### Option 2 — Docker + nginx

The main image now bundles `certbot`. If you keep the legacy flow, the `docker/docker-compose.yml` would mount `/etc/letsencrypt:/etc/letsencrypt:ro` into the `flexedge-web` container so certificates managed by the existing host `certbot` are visible to TLS Manager — and you'd set `CERTBOT_LIVE_DIR=/etc/letsencrypt/live` in `.env` to override the new default.

To issue a certificate for a *target service* (not the webapp itself):

```bash
docker compose -f docker/docker-compose.yml \
  run --rm certbot certonly --webroot -w /var/www/certbot \
  -d service.yourcompany.com
```

#### Option 3 — Coolify / Traefik

The webapp's own TLS is handled by Traefik and does not use certbot. To use TLS Manager via the legacy flow, either:

1. Run certbot on the **host** and bind-mount `/etc/letsencrypt:/etc/letsencrypt:ro` into the Coolify container (add under "Persistent Storage" in Coolify UI), then set `CERTBOT_LIVE_DIR=/etc/letsencrypt/live` in `.env`
2. Or run a dedicated certbot sidecar container that writes to a shared volume mounted into the FlexEdgeAdmin container

For Coolify deployments the **Let's Encrypt CRUD flow above is usually simpler** — FEA owns everything under `/app/data/config/letsencrypt/` and the host doesn't need certbot at all.

### Renewal hook (legacy — superseded by LE.3 scheduler for HTTP-01 certs)

> **Since LE.3 (2026-05-29)** the built-in lazy-sweep scheduler handles HTTP-01 cert renewal automatically. The deploy-hook path below is still supported as a fallback for operators who run certbot on the host or via a sidecar (legacy flow), or for DNS-01 wildcard certs which the scheduler skips by design.

If you are on the legacy certbot flow and want FEA to redeploy engine configurations after each host-cron renewal:

1. **TLS Manager → Renewal Hook** — shows the ready-to-install shell script + the API token. The page carries a yellow "Legacy path since LE.3" banner to make the status clear.
2. Copy the script to `/etc/letsencrypt/renewal-hooks/deploy/flexedge-tls-renew.sh` and `chmod +x`, or click **Install Automatically** (requires write access to the hooks dir from the container — works natively in Options 1 and 2). A sibling `.token` file (`chmod 0600`) is written alongside the script so the bearer token is never embedded in the script body.

The script calls `POST /tls/api/renew` with the renewed domain. All deployments linked to that certificate (and with auto-renew enabled) are re-deployed automatically, including SMC policy upload.

### PFX / PKCS#12 import

Third-party or vendor-issued certificates can be imported directly without certbot. Open **TLS Manager → Certificates → Import PFX**, upload a `.pfx` or `.p12` file and provide the password. FEA parses the bundle in-process, validates it (wrong password, expired cert, key/cert mismatch, and clobbering an active LE-tracked lineage are all refused with a specific error), then writes certbot-layout PEM files under `${FEA_PFX_DIR}` (default `<config dir>/imported-certs/<slug>/`). A `ManagedCertificate` row is created and the cert appears immediately with a blue **PFX** source badge. Click **Deploy** on the cert row to run the standard 5-step engine pipeline — no changes to the deploy workflow.

Re-uploading a PFX with the same CN replaces the on-disk files and refreshes the DB row in place (no duplicate). PFX certs are excluded from the LE.3 auto-renewal sweep — renewal is operator-initiated; download a new PFX and re-import.

`${FEA_PFX_DIR}` is included in the **Admin Portal → Backup** ZIP and wiped by Factory Reset alongside other on-disk artifacts.

### Cert expiration dashboard + SMTP alerts

**TLS Manager → Expirations** (`/tls/expirations`) lists every tracked cert across all three sources (LE HTTP-01, LE DNS-01, PFX) with live days-to-expiry read from `<lineage>/cert.pem` and colour-graded urgency badges:

| Badge colour | Days remaining |
| ------------ | -------------- |
| Green | > 30 |
| Blue | 14–30 |
| Yellow | 4–14 |
| Red | ≤ 3 |
| Hard red | Expired or lineage missing on disk |

**Per-Domain SMTP config** at **TLS Manager → SMTP** (`/tls/smtp`): host, port, security (`STARTTLS` / `SMTPS` / plain), username, Fernet-encrypted password, comma-separated recipients, and configurable alert thresholds (default `30,14,7,3,1` days). A **Send test email** button validates the config; `last_test_status` is shown alongside the form so you can confirm deliverability at any time.

A lazy-sweep scheduler (same 1-hour gate pattern as LE.3) fires automatically when the expirations page is loaded. The first threshold `T ≤ days_to_expiry` that hasn't yet fired for a cert triggers an alert; subsequent sweeps are idempotent until expiry crosses the next threshold. A **Sweep now** button bypasses the gate for immediate manual runs. The notification log at `/tls/expirations/notifications` records every alert sent with recipients, status, and any error snapshot.

**Dry-run mode**: set `FEA_SMTP_DRY_RUN=1` to write rendered `.eml` files to `${FEA_SMTP_DRY_RUN_LOG_DIR:-/tmp/fea-smtp}` instead of opening an SMTP socket. Useful for lab validation before pointing at a real mail server.

### Troubleshooting TLS Manager

**No certificates in "Discovered"** — check the container can read `${CERTBOT_LIVE_DIR}` (default `<config dir>/letsencrypt/live`):

```bash
docker exec flexedge-admin ls ${CERTBOT_LIVE_DIR:-/app/data/config/letsencrypt/live}
```

Empty result + new-flow: no certs issued yet — submit one at `/tls/letsencrypt/new`. Empty result + legacy-flow: verify `CERTBOT_LIVE_DIR` in `.env` points at your external lineage directory and the bind-mount exposes it (read-only is fine for the legacy flow). Permission denied on the new flow: see the next entry.

**Let's Encrypt CRUD fails with "Read-only file system: `/etc/letsencrypt/.certbot.lock`"** — certbot was launched against its compiled-in defaults instead of the config dir. This was the LE.2 first-run bug surfaced 2026-05-11; the fix is in `webapp/letsencrypt_certbot.py` which now passes explicit `--config-dir` / `--work-dir` / `--logs-dir` to every invocation. If you hit this, your container is running pre-hotfix code — pull the latest image and restart.

**Let's Encrypt CRUD fails with "unauthorized" / HTTP-01 challenge timeout** — Let's Encrypt couldn't fetch the challenge file. Verify:

- `http://<your-fqdn>/.well-known/acme-challenge/test` is reachable from the public internet (port 80 open, DNS pointing at the FEA host, no upstream HTTPS-only redirect)
- nginx/Traefik forwards `/.well-known/acme-challenge/*` to FEA's gunicorn (the proxy rule shown earlier in this section)
- The `CERTBOT_WEBROOT` directory exists and is writable inside the container (`ls /app/data/config/letsencrypt-webroot` from `docker exec`)

**Deployment fails with "SMC login failed"** — check the TLS dashboard's Activity Log for the full error. Most likely the tenant's Default Domain in Admin Portal doesn't match what the API key can access. For domain-scoped keys, the Admin Portal connection form auto-suggests the domain name from the API client name.

**An engine is missing from the dropdown** — the engine list covers all SMC types (`single_fw`, `fw_cluster`, `single_layer2`, `layer2_cluster`, `virtual_fw`, `master_engine`, `single_ips`, `virtual_ips`, `virtual_firewall_layer2`, `cloud_single_fw`). If an engine is still missing:

- Check the API key has the engine listed as a *granted element* in SMC Management Client → Administration → Access Rights → API Clients → *key* → Permissions
- Check the engine belongs to the same admin domain as the tenant's configured login domain
- The Activity Log records every `fetch_engines` query with the full returned list

**"Could not determine active policy" warning** — the engine has no installed policy. Run `firewall policy-upload --name <engine>` via CLI first, or assign a policy in SMC Management Client.

**Renewal webhook returns 401** — the token in the deploy-hook script no longer matches `<config dir>/.tls_api_token`. Regenerate the script from **TLS Manager → Renewal Hook** and re-install it.

**Deployment succeeds but TLS inspection doesn't work** — verify the policy was actually uploaded (check the "Upload" step detail), the engine's TLS inspection is enabled in SMC Management Client (*{engine} → Add-Ons → TLS Inspection*), and the access rule isn't shadowed by a higher-priority rule (new rules are inserted at position 1 by default but the policy may have higher-priority rules above the auto-managed section).

---

## DHCP Reservation Manager

The DHCP Manager (`/dhcp/*`, admin-only) lets operators define MAC-to-IP reservations on engines with the internal DHCP server enabled. The SMC REST API doesn't expose DHCP reservations, so the feature combines two storage layers:

- **SMC Host elements** = source of truth (`Host.name`, `Host.address`, MAC stored in `Host.comment` via the marker `[flexedge:mac=aa:bb:cc:dd:ee:ff]`).
- **Per-node SSH** = the deployment surface — Phase 4 writes `host { }` blocks into `/data/config/base/dhcp-server.conf` on each cluster node. Phase 1c (shipped) sets up the SSH credentials; Phase 1b reads `dhcpd.leases` from each node.

**Phase status as of v2.2.0-dev:** scope discovery, reservation CRUD, SSH credentials, the lease viewer and the engine-side reservation push (Phase 4) are live. On each deployment the push stays disabled until an administrator confirms the Phase 0 persistence test: that `dhcp-server.conf` survives a reboot and a policy upload on a real cluster.

### Operator workflow

1. **Set the FEA source IP per tenant** — DHCP Manager → Credentials, Card 1. Click the magnifier to auto-detect FlexEdgeAdmin's public IP, or type whatever IP the engine will see when FEA connects (LAN IP if on the same private subnet). One-time per tenant.
2. **Discover scopes** — DHCP Manager → Scopes → pick a tenant + API key + engine → Discover. Every interface (and VLAN child) with the internal DHCP server enabled appears as a row. Enable the scope to start managing it.
   To see the interfaces that are *not* DHCP scopes as well, switch on **Show all interfaces** in the Tracked scopes card. It adds every other interface of the Domain's firewalls, greyed, with its name (the Comment set in SMC) and subnet and one of: **No DHCP**, **DHCP on · not discovered** (run Discover for that engine), **Scope hidden** (the engine has no verified credentials) or **Unknown** (SMC could not be read). It is off by default; the list comes from SMC and is cached — **Refresh from SMC** reads it again.
   **Export devices** — tick the rows you want (the box in the header ticks all) and press **Export devices**. The Excel file has a first sheet, *Interfaces*, with one row per selected interface, and one sheet per interface listing every known device: DHCP leases (read from the firewalls when you export), reservations, the hosts found by the last **Scan subnet** of that scope, and the hosts found by Engines → Tools → Scan on that interface. The export does not scan anything itself: run **Scan subnet** on a scope first if you want its hosts without a lease in the file. The *Notes* column of the first sheet says what was not available for each interface.
3. **Discover the cluster** — Credentials page, Card 2: pick the same tenant + key + engine → Discover nodes. FlexEdge enumerates each node's NDIs (Node Dedicated IPs) by walking the engine's physical-interface config, and detects whether the cluster uses **Node-Initiated Contact** (via the `reverse_connection` flag).
4. **Install the SSH allow rule** — the rule install card shows checkboxes per candidate IP, one per node. SMC-initiated cluster: all pre-checked (one rule covers the whole cluster). Node-initiated cluster: explicit selection required (the engine's primary mgmt IP usually isn't reachable from FEA in this mode). Click **Install rule + push** to create the `flexedge-dhcp-mgmt-ssh-<engine>` rule with all chosen IPs as destinations and push the policy.
5. **Bulk-enroll nodes** — green **Enroll all (N)** button at the top of the cluster nodes section enrolls every unenrolled node in one batch: ONE SMC session, ONE per-engine lock, parallel-friendly. For each node FlexEdge sets a 64-char random root password via `change_ssh_pwd` and SSH-connects to capture the host fingerprint. Operator never types or sees a password. Per-node Auto-enroll buttons remain for surgical single-node operations.
6. **Add reservations** — back on the scope detail page, **New reservation** opens the Host CRUD form. The MAC is stored as a marker in the SMC Host's `comment`. To import existing Host elements that already carry the marker, click **Sync from SMC**.
7. **Inspect leases** — scope detail → **View leases**. Reads `/spool/dhcp-server/dhcpd.leases` from every enrolled cluster node, merges them, and cross-checks each lease against tracked reservations: green badge = matches, red = IP mismatch with reservation, grey = pool client.
8. **Deploy reservations to the engine** — pending Phase 4. Today the **Deploy** button on the scope page logs the intent only.

### Subnet active-discovery scan

The lease viewer (`/dhcp/scopes/<id>/leases`) carries a **Scan subnet** button next to Refresh. Clicking it runs a parallel ICMP sweep + arping fallback from the cluster's primary verified node, then joins the results with `dhcpd.leases` to classify every IP into one of six discovery states. In-pool responders without a lease (typically static IPs or new clients) are promoted into the upper table where they can be ticked and added to reservations directly. Out-of-pool responders appear in a separate "Discovered hosts" card below.

The button opens a small modal with three range options (Scope / Full subnet / Custom range). Anything bigger than /24 requires an explicit confirmation; hard cap at 4096 hosts (= /20). The scan runs in a background thread with a live progress bar + 10-line rolling log so big subnets don't block the page.

**OUI vendor decoration.** Both the lease table and the discovered-host table show a vendor name alongside each MAC address (e.g. `00:50:56:… · VMware`). The OUI database is downloaded once from `$FEA_OUI_DB_URL` (default: maclookup.app JSON feed) and cached at `${FEA_OUI_DB_PATH:-<config dir>/oui.json}`. A **Refresh OUI DB** button on the scan picker keeps it current; record count and age are shown in the picker's status card.

### Summary view

The DHCP Manager dashboard (`/dhcp/`) gives at-a-glance health of the whole feature:

- **Top stats row** — tracked scopes / enabled / total reservations / out-of-sync.
- **Credentials stats row** — enrolled engines / total node credentials / verified (with red "N failing" badge if any) / SSH allow rules in policies.
- **Enrolled clusters & nodes table** — one row per (tenant, engine) showing node count + chip list (`n0, n1, n2`), status pills (green ok / red failing), rule name with multi-IP indicator (`+N more`), and last-verified timestamp. Direct link to the credentials page for management.

### Required SMC API permissions

The API key used for DHCP Manager must allow:

- Reading engine config (`engine.physical_interface`, `engine.nodes[i].interface_status`)
- Reading and editing the active policy (`fw_policy.fw_ipv4_access_rules.create / .delete`, `engine.upload`)
- Calling `node.ssh(enable=...)` and `node.change_ssh_pwd(...)` per cluster node — typically only **admin-role** API clients have these rights

If the key lacks `change_ssh_pwd` permission, auto-enrollment fails with the SMC error in the activity log. Either grant the right or use a key that has it.

### Network requirements (untrusted-zone deployments)

FlexEdgeAdmin is often deployed on a different network than the engines (Coolify host, dedicated VM, etc.). For SSH to work, the engine must accept port 22 from FEA's egress IP. The DHCP Manager handles this by installing an SSH allow rule on the engine's policy at enrollment time:

- **Source** = the FEA source IP for that specific engine (defaults to the Domain-wide `flexedge_source_ip`, but can be overridden per engine via the editable **"FEA source IP for this rule"** field on the install form — useful when FEA reaches different engines from different egress addresses behind 1:1 NAT).
- **Destination** = a Host element pointing to the chosen engine interface IP.
- **Service** = TCP/22.
- **Action** = Allow.
- **Lifetime** = until you click **Remove SSH rule** OR delete the last credential for that engine. Both paths re-upload the policy.

**Per-engine source-IP override (2026-05-31).** When you need a different source IP per engine (e.g. multi-homed FEA behind 1:1 NAT), type it into the **FEA source IP for this rule** field at install time. The drift-resolution **Overwrite** / **Add** controls for an existing rule also carry an editable source-IP field. When the rule already exists, the install form hides the source field and surfaces a **Change rule source IP** card instead — the field only appears when no rule exists yet, removing the earlier UX confusion where a source-IP field was shown but silently ignored.

Intermediate firewalls (between FEA and the engine) are out of scope — the operator owns those.

### Security model (Phase 1c)

| Layer | Mechanism |
| ----- | --------- |
| Authentication | Password (Fernet-encrypted in DB), generated by FlexEdge — operator never sees it |
| Server identity | Host fingerprint pinned at first contact; `paramiko.MissingHostKeyPolicy` rejects mismatches |
| `authorized_keys` | NOT modified — engine config is left untouched |
| Audit | Every SMC API call carries a comment with operator email + FEA hostname (visible in Management Client policy audit log) |
| Concurrency | Per-engine `threading.Lock` prevents simultaneous `change_ssh_pwd` calls |
| Recovery | A3 path — when a verify call fails with `paramiko.AuthenticationException`, the credential row gets a **Force re-bootstrap** button that rotates the password again via SMC |

### Troubleshooting DHCP Manager

**Discovery returns 0 scopes on an engine you know has DHCP active** — hit the diagnostic endpoint:

```text
GET /dhcp/api/tenants/<TID>/api-keys/<KID>/engines/<engine>/interfaces/debug
```

It dumps the raw SMC interface JSON plus the walker's per-level decisions. If `dhcp_here` is `false` on a level you expect, share the JSON shape and the parser can be extended (it currently handles top-level + node-nested + dict/string config values).

**"Tenant FEA source IP not configured" error during rule install** — set it on the Credentials page, Card 1, before enrolling.

**SSH bootstrap fails at `connect` stage** — the SSH allow rule is in place but the path is still blocked. Check intermediate firewalls between FEA and the engine. The TCP probe is short (10s default) and aborts cleanly without mutating the engine.

**SSH bootstrap fails at `change_pwd` stage** — usually permission. The API key needs admin rights to call `node.change_ssh_pwd`. Check the activity log for the SMC error message.

**Re-verify says "host key mismatch"** — the engine's host key changed (typically a re-image). Click **Force re-bootstrap** — TOFU re-captures the new fingerprint and rotates the password.

**Re-verify says "AUTH_FAIL"** — someone changed root's password out of band. Click **Force re-bootstrap** — the password is rotated via SMC API and re-stored.

**Manual rule removal refused with "credentials still depend on it"** — delete the credentials first; the rule auto-tears-down when the last one goes.

**Rule shown as "found in our records but missing from policy"** — admin removed it from Management Client. The credentials page surfaces a banner with **Recreate rule** button.

---

## UI Features

### Sidebar — drag-and-drop section reorder (2026-05-31)

Every sidebar section (Navigation, TLS Manager, Engines, DHCP Manager, etc.) is draggable. Grab the `⠿` grip icon on a section header and drop it above or below another section to reorder. The new layout is saved per user server-side (`User.sidebar_section_order`) and syncs across browsers — different operators get independent layouts on the same deployment.

Sections added in future releases always appear at the bottom of their default group until the operator repositions them, so upgrades never hide new features.

### Top-center quick search

Press `Cmd/Ctrl+K` from anywhere to open the global search overlay. Results group into **Features** (every menu destination) and **Cached SMC elements** (hosts, networks, services, groups visible in the active Domain's cache). Arrow keys to navigate, Enter to open, Esc to close.

### Pinned bookmarks bar

Click the ★ in the topbar to pin the current page. Pinned pages render as chips in a thin bar below the topbar. Click × on any chip to unpin. Stored in `localStorage` (`flexedge_pins_v1`), per-browser, max 12 pins.

---

## Publishing a Clean Release

The development repository may contain client-specific migration scripts and data. To publish a sanitized version to the public repo:

```bash
./scripts/pack-release.sh                       # Build, commit, push (default)
./scripts/pack-release.sh --no-push             # Build and commit only
./scripts/pack-release.sh --message "v2.1.0"    # Custom commit message
```

The script builds a clean `./FlexEdgeAdminProd/` folder, sanitizes client data, runs a leak-detection scan, commits, and pushes to `https://github.com/smaterazzi/FlexEdgeAdminProd.git`. The full workflow is described in the development repository.

---

## Verifying the running version

Three ways to confirm which build is actually live on a given server:

**1. Web UI sidebar** — every page shows `v{version} ({commit})` in the footer. Hover for the full commit SHA and ISO build date. Click to open `/version` JSON.

**2. `/version` endpoint** (unauthenticated, safe for monitoring):

```bash
curl -s https://admin.example.com/version | jq
```

Returns:

```json
{
  "version":     "2.1.0",
  "commit":      "ba60b5b",
  "commit_full": "ba60b5b0abc...",
  "build_date":  "2026-04-22T01:02:32Z",
  "display":     "v2.1.0 (ba60b5b) 2026-04-22"
}
```

**3. Docker env** — inspect what was baked into the image at build time:

```bash
docker exec flexedge-admin env | grep FLEXEDGE_
```

### Compare against the source repo

```bash
# Short commit of the latest code:
git log -1 --format="%h %ci %s"

# Latest released version in CHANGELOG:
grep -m1 -o '## \[[^]]*\]' CHANGELOG.md
```

If the `/version` `commit` matches your local `git rev-parse --short HEAD`, the deployed build corresponds to your source tree. If it shows `"commit": "unknown"`, the image was built bypassing `deploy.sh` / `make dev` / `make prod` (e.g. raw `docker compose build`), so the metadata wasn't injected. Rebuild via `./deploy.sh` to fix.

---

## Troubleshooting

### Container/service won't start

```bash
# Docker (options 2 & 3)
docker compose -f docker/docker-compose.yml logs -f flexedge-web

# Standalone (option 1)
sudo journalctl -u flexedge.service -n 50
```

Common issues:

- `FLASK_SECRET_KEY is not set` → generate: `python3 -c "import secrets; print(secrets.token_hex(32))"`
- `Encryption key file not found` → ensure `config/` directory is writable
- `Azure AD errors` → verify `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` in `.env`

### Login redirects to wrong URL

The app runs behind a reverse proxy in all three options. The proxy must set `X-Forwarded-Proto: https` and `X-Forwarded-For` headers. The app includes `ProxyFix` middleware to handle this — nginx, Traefik/Coolify, and Apache all set these headers by default.

If Azure AD reports "redirect URI mismatch": confirm the exact URL in the App Registration matches what the app generates. For Coolify, it must be `https://<your-domain>/auth/callback`. Register `https://<your-domain>/logged-out` alongside it so Logout returns to the sign-in page.

### Setup wizard doesn't appear

The setup wizard only shows when the database has zero users. To re-run setup:

```bash
# Option 1 — standalone
sudo systemctl stop flexedge
sudo rm /etc/flexedge/flexedge.db
sudo systemctl start flexedge

# Option 2 — docker + nginx
rm config/flexedge.db; make dev

# Option 3 — Coolify
# Use the "Terminal" to delete /app/data/config/flexedge.db, then redeploy
```

### SMC connection fails

Verify the server can reach your Forcepoint SMC (firewall, VPN, routing). From inside the container (options 2, 3):

```bash
docker exec flexedge-admin python -c \
  "import requests; print(requests.get('https://smc.yourcompany.com:8082', verify=False).status_code)"
```

### TLS certificate issues (option 2 only)

```bash
docker compose -f docker/docker-compose.yml -f docker/docker-compose.prod.yml \
  exec certbot certbot certificates

# Force renewal
docker compose -f docker/docker-compose.yml -f docker/docker-compose.prod.yml \
  exec certbot certbot renew --force-renewal
```

For Coolify (option 3), TLS is managed automatically by Traefik — check the app's **Logs** tab in Coolify if certificates aren't appearing.

---

## Architecture Summary

| Component | Option 1 (Standalone) | Option 2 (Docker+nginx) | Option 3 (Coolify) |
| --------- | --------------------- | ----------------------- | ------------------ |
| Reverse proxy | nginx (host) | nginx container | Traefik (Coolify) |
| TLS | certbot (host) | certbot container | Traefik + Let's Encrypt |
| App server | gunicorn (systemd) | gunicorn (container) | gunicorn (container) |
| Database | SQLite in `/etc/flexedge/` | SQLite in bind mount | SQLite in named volume |
| Process manager | systemd | Docker `restart: unless-stopped` | Coolify |
| Logs | `journalctl` | `docker compose logs` | Coolify UI |
| Updates | `git pull && installer` | `./deploy.sh --update` | Coolify Redeploy / webhook |
