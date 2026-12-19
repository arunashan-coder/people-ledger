# People Ledger
A private, owner-authenticated professional intelligence application. Source code is public; never commit LinkedIn exports, personal records, database backups or secrets.

## Features
Connection analytics and search; LinkedIn growth and content planning; sales pipeline; government and academy opportunities; competitor watch; meeting briefs; research evidence; notes, CSV/JSON imports, filtered exports and JSON backups. Classifications are heuristic. Imported titles are not verified current titles. No scraping, live LinkedIn sync, automatic messaging, or external CRM integration is enabled.

## Cloudflare Workers
1. Create a D1 database called people-ledger, copy its ID into wrangler.jsonc.
2. npm install; npm run build; npm test.
3. Run npx wrangler d1 migrations apply people-ledger --remote.
4. Configure OWNER_PASSWORD (at least 16 characters) and SESSION_SECRET (at least 32 random characters) using Cloudflare encrypted Worker secrets, not Git. Use a unique high-entropy password, and rotate session secret to invalidate all active sessions.
5. Deploy using npx wrangler deploy or connect this repository in Workers Builds. Use npm run build as build command and npx wrangler deploy as deploy command. Configure migrations before launch.
6. Sign in, then import Connections.csv or the prepared private JSON file. Multiple batches are idempotent by profile URL or name/company/date; retry interrupted imports. No raw comments or contact emails are required.
7. In Data & privacy, download private backups. Keep them encrypted. JSON import restores connection rows and archive aggregates, not notes or workspace items yet.

## Security
API requires a signed, eight-hour HttpOnly Secure same-site session. Password attempts limited per IP, same-origin mutation checks, source URL validation, escaped rendering and restrictive content security policy. Static shell has no personal data. Single-owner application; no multi-user roles. For production, prefer Cloudflare Access as an additional gate. No secrets in repository. Tests use synthetic data only.
