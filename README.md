# Shrapnelx — community platform

Shrapnelx is a React/Electron community app with a Node.js + Socket.IO API. GitHub is the source-control and automation hub. GitHub Pages hosts the static website; the authenticated API and persistent database run on a separate Node hosting provider (the included Render blueprint is one option). GitHub Pages cannot run the Node API or hold a persistent SQLite database.

## Security included in this build

- Passwords hashed with bcrypt.
- 12-hour signed sessions and short-lived, separate MFA challenge tokens.
- TOTP authenticator-app 2FA (RFC 6238) with enrollment confirmation.
- SMS phone-number 2FA with one-time codes, five-minute expiry, and bcrypt-hashed codes; SMS is sent only through operator-configured Twilio credentials.
- Rate limits on registration, login, MFA enrollment, and SMS code requests.
- Helmet security headers, strict production JWT-secret requirement, server-side owner checks.
- Socket.IO requires a valid signed user token; channel membership is checked on the server before joining or sending.
- Chat abuse controls: bounded message size, control-character rejection, per-socket rate limiting and repeated-message suppression; security events are recorded.
- Secrets are environment variables and must never be committed to Git.

These are foundational anti-abuse protections, not a guarantee that every attack is prevented. Before a public launch, add independent security testing, account recovery, verified email, recovery codes, moderation workflows, alerting, backups, privacy policy, and a review of data-retention requirements. TOTP is preferable to SMS; SIM-swap and carrier-delivery risks make SMS a weaker second factor.

## 1. Run locally

Requirements: Node.js 20+ (Node 22 recommended).

```bash
npm install
cp apps/server/.env.example apps/server/.env
```

Set a unique random `JWT_SECRET` (at least 40 characters) in `apps/server/.env`. Set `OWNER_EMAIL=dodgecookiw@gmail.com` if this is the intended owner account.

Terminal 1:

```bash
npm run dev:server
```

Terminal 2:

```bash
npm run dev:desktop
```

The API defaults to `http://localhost:3100`.

## 2. GitHub website deployment

1. Create a GitHub repository named `Shrapnelx` (or choose another repo name) and push this folder to its `main` branch.
2. In repository Settings → Pages, choose **GitHub Actions** as the build/deployment source.
3. In Settings → Secrets and variables → Actions → Variables, add `VITE_API_URL` with the public HTTPS URL of your deployed API, e.g. `https://shrapnelx-api.onrender.com`.
4. Push to `main`. `.github/workflows/pages.yml` builds `apps/desktop` and deploys it to GitHub Pages.

The website address will be `https://YOUR-GITHUB-USERNAME.github.io/Shrapnelx/` unless a custom domain is configured. GitHub Pages hosts the browser client only; it does not host Node.js, Socket.IO, SMS sending, or the database.

## 3. Deploy the API

1. Connect the same GitHub repository to Render.
2. Apply the included `render.yaml` blueprint. It creates a Node web service and a persistent disk for SQLite.
3. Set `CLIENT_ORIGIN` to the exact GitHub Pages origin, e.g. `https://YOUR-GITHUB-USERNAME.github.io` (no trailing slash).
4. To enable phone 2FA, set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, and `TWILIO_FROM_NUMBER` in the Render service environment. Use a Twilio number approved for SMS and comply with local messaging rules. SMS fees may apply.
5. Copy the Render deploy hook into GitHub repository Settings → Secrets and variables → Actions → Secrets as `RENDER_DEPLOY_HOOK`. The API workflow then triggers a deployment when server files change.
6. Set the repository variable `VITE_API_URL` to the Render HTTPS API URL and rerun the Pages workflow.

Keep `JWT_SECRET`, Twilio credentials, deploy hooks, and database backups private. Do not add `.env`, `.db`, or credential files to the repository.

## Two-factor setup

After signing in, open Settings → Security. Authenticator setup displays a manual key and `otpauth://` URI; add it to an authenticator app, then enter the current six-digit code to enable it. Phone setup requires a number in international E.164 format, an SMS verification, and Twilio environment variables. At login, users with either factor enabled must complete the second step.

## Notes

- SMS 2FA is optional; authenticator TOTP is recommended.
- A lost authenticator/phone recovery process is not implemented yet. Do not enable 2FA on a production account until an operator-supported recovery path is available.
- The desktop client can use the same API by setting its API server address in Settings.
- Payment checkout, voice/video, and a signed Windows installer are separate release tasks.
