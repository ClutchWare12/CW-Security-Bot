# 🛡️ CW Security Bot + CW Security Dashboard

ClutchWare Discord security bot with a private staff dashboard, designed for Render deployment.

## Included protection
- Message flood detection and temporary timeouts
- Detection and removal of selected suspicious invite / scam-pattern messages
- Anti-nuke monitoring for channel deletions, role deletions, mass bans and kicks
- Alerts for Discord accounts younger than 3 days
- Administrator-only manual lockdown and unlock
- Security setup and status slash commands
- Private dashboard with staff login, live bot/server status and recent security alerts
- Authenticated emergency lockdown controls from the dashboard

## Render environment variables
- `BOT_TOKEN` — bot token; keep it private
- `CLIENT_ID` — `1582449207896444990`
- `GUILD_ID` — ClutchWare server ID
- `LOG_CHANNEL_ID` — private security log channel ID
- `OWNER_IDS` — trusted Discord user IDs, separated by commas
- `DASHBOARD_USERNAME` — staff dashboard username
- `DASHBOARD_PASSWORD` — long, unique staff dashboard password
- `DASHBOARD_SESSION_SECRET` — random secret of at least 32 characters

Do not commit real credentials to GitHub. Add the dashboard credentials only in Render's Environment settings. Keep the Render service as a Web Service so it can serve the dashboard.

Build command: `npm install`
Start command: `npm start`
Runtime: Node 20 or newer.

## Dashboard
Open the Render service URL to access the staff login. The dashboard session expires after 8 hours. The dashboard login is rate-limited and uses an HTTP-only, same-site cookie. Emergency lockdown controls are available only after staff login.

## Discord setup
Enable Server Members Intent and Message Content Intent in the Developer Portal. Give the bot View Audit Log, Moderate Members, Manage Messages, Manage Channels, View Channels and Send Messages. Keep the bot's role above the roles it may timeout.

## Slash commands
- `/security-setup`
- `/security-status`
- `/lockdown action:lock`
- `/lockdown action:unlock`

## Safety
Anti-nuke monitoring alerts and attempts to timeout the suspected executor; it does not automatically ban users or delete roles. Lockdown changes @everyone's Send Messages permission in text and announcement channels. Test in a private server before relying on automated moderation. Configure a private log channel and trusted IDs before production use.
