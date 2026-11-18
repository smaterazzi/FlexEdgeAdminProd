# Portal doctor worklog — FlexEdgeAdmin

Application Portal compatibility, spec v1.3.0, target `coolify`
(`.portal-doctor.json`). Identity slug `flexedge-admin`, default port 8088.
The compliant artefact is the public release folder `scripts/pack-release.sh`
builds (what Coolify builds); the doctor is run against that folder.

- restart-script: done — restart.sh in the repo root, executable, -p PORT (default 8088), kills the prior instance by .pid and the port's LISTEN socket only, starts gunicorn daemonized with the Dockerfile's flags, writes .pid (PID, port), idempotent
- dockerfile: done — root Dockerfile binds 0.0.0.0:$PORT (default 8088), EXPOSE 8088, non-root appuser (uid 10001), HEALTHCHECK curls /health, no secrets baked in
- health-endpoint: done — public GET /health (no auth, no redirect); 200 when the database answers SELECT 1, 503 otherwise
- health-identity: done — /health returns {"status", "app": "flexedge-admin", "version", "git_sha"}; slug in shared/version.py APP_IDENTITY
- persistent-data: done — every persisted path resolved by shared/paths.py from $DATA_DIR (default ./data, image /app/data); Dockerfile sets ENV DATA_DIR=/app/data, creates it and chowns it to appuser before USER; compose init service chowns volumes from the old root-run image
- structured-logging: skipped — audit log lives in the app's platform_logs (/logs); a key-authenticated endpoint is deferred
