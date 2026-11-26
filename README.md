# artemis-runner

Browser runner for Artemis Cloud Workspace. Code only: no secrets live in this repo.
It polls the Artemis bot over HMAC-signed HTTPS, runs approved browser jobs in headless Chrome
(Playwright), and reports steps and screenshots back.

Secrets (added by the owner in Settings > Secrets and variables > Actions):
- `ARTEMIS_URL`: the bot's base URL
- `RUNNER_SECRET`: shared signing secret (same value as the bot's `CWS_RUNNER_SECRET`)

Safety: private/internal networks, school platforms, payment pages, CAPTCHAs and password
fields are refused; submit/send/delete steps wait for the owner's approval.
