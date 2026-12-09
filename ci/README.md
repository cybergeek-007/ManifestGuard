# Operating ManifestGuard

ManifestGuard's hosted configuration is for one trusted team in one workspace. Members share one workspace key and can access its reports and watchlist. Use a separate deployment and data volume for each workspace.

## Deploy and verify

1. Provision the Render service from `render.yaml`. The Blueprint specifies one paid instance and a persistent disk mounted at `/var/data/manifestguard`.
2. Set `MANIFESTGUARD_ACCESS_TOKEN` in Render's secret environment settings. Generate a value with `python -c "import secrets; print(secrets.token_urlsafe(32))"` and store it in your team secret manager.
3. Deploy `frontend/` as the Vercel project root. Set `VITE_MANIFESTGUARD_API_URL` to the backend URL followed by `/api`. For custom hosts, update the backend's `ALLOWED_ORIGINS`, the frontend CSP in `frontend/vercel.json`, and the companion's allowed dashboard and API hosts.
4. Check `/api/health` for HTTP 200. It verifies the scan worker and workspace database. Confirm a report link prompts for the key, then run an installed scan and download its report.

Render's persistent disk requires a paid service and attaches to a single instance. Disk-backed redeploys have a brief interruption. [Render persistent disks](https://render.com/docs/disks)

## Access and retention

- Rotate the workspace key by changing the server secret and restarting the API. Existing browser sessions will prompt for the replacement the next time they contact the API.
- Workspace credentials go in the Authorization header. The dashboard retains the key in the current browser tab's session. The companion popup uses the key for submission and clears the field after success.
- Production prunes scan records after 30 days by default. Configure `MANIFESTGUARD_RETENTION_DAYS` to set your policy. Watchlist entries persist until removed. Exports are generated on demand and removed after download.
- Ordinary installed scans can restart after an interruption. A scan submitted with a browser-supplied AI key requires resubmission after a restart. The key is held in memory for the job.
- Authenticated status polling reports queued, running, completed, or failed states. Responses include `X-Request-ID`. Use it to correlate API errors with request logs. Scan worker logs record the scan ID, outcome, and duration.

## Back up and restore

Run `python -m backend.backup /path/to/new-backup.sqlite` on the API instance. The command makes and checks an online backup of the SQLite workspace database. Move the result to encrypted off-host storage. It contains reports, watchlist records, pending inventory payloads, and queue state. The separate analysis caches can be rebuilt.

To restore, stop the API, retain the current volume as a recovery copy, and stage the verified backup as `manifestguard.db` on a clean volume. Start the API against the restored volume, then check readiness, report access, and the watchlist. Keep the previous volume until the restore passes.

## Deployment checks

The CI workflow and Render install the pinned dependencies in `requirements-production.txt` on Python 3.12. GitHub Actions builds the frontend and tests the scanner and production API on pull requests. [GitHub Actions workflow](../.github/workflows/ci.yml)

Before releasing a scoring change, run `python -m evaluation.run_evaluation --live` and review precision, recall, false positives, and coverage together. Unavailable packages can change the evaluated subset.
