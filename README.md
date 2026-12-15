# 🛡️ CW Security Bot + CW Security Dashboard

ClutchWare Discord security bot with a private, Discord-authenticated staff dashboard, designed for Render deployment.

## Included protection
- Message flood detection and temporary timeouts
- Detection and removal of selected suspicious invite / scam-pattern messages
- Anti-nuke monitoring for channel deletions, role deletions, mass bans and kicks
- Alerts for Discord accounts younger than 3 days
- Administrator-only manual lockdown and unlock
- Security setup and status slash commands
- Premium black / purple security dashboard with live bot/server status and recent alerts
- Discord OAuth sign-in with server membership and staff authorization checks
- Authenticated emergency lockdown controls

## Render environment variables
- `BOT_TOKEN` — bot token; keep it private
- `CLIENT_ID` — Discord application ID
- `GUILD_ID` — ClutchWare server ID
- `LOG_CHANNEL_ID` — private security log channel ID
- `OWNER_IDS` — approved staff Discord user IDs, separated by commas
- `STAFF_ROLE_IDS` — approved Discord staff role IDs, separated by commas
- `DISCORD_CLIENT_SECRET` — OAuth2 client secret from the Discord Developer Portal
- `DASHBOARD_BASE_URL` — full public Render service URL, with no trailing slash (for example `https://your-service.onrender.com`)
- `DASHBOARD_SESSION_SECRET` — random secret of at least 32 characters

The dashboard grants access only to a member of the configured ClutchWare server who has Administrator permission, has a role listed in `STAFF_ROLE_IDS`, or has their user ID listed in `OWNER_IDS`. Do not put ordinary member IDs or the bot's token in public files.

## Discord OAuth setup
In the Discord Developer Portal, open your CW Security Bot application → OAuth2 → General. Copy the Client Secret into Render as `DISCORD_CLIENT_SECRET`. Add this exact redirect URL to OAuth2 Redirects:

`https://YOUR-RENDER-SERVICE.onrender.com/auth/discord/callback`

Replace the hostname with your actual Render service hostname. Set `DASHBOARD_BASE_URL` to that same hostname, without a trailing slash. The application ID remains `CLIENT_ID`.

Build command: `npm install`
Start command: `npm start`
Runtime: Node 20 or newer. Keep the service as a Render Web Service.

## Dashboard
Open the Render service URL and choose **Continue with Discord**. The dashboard session expires after 8 hours and uses a signed, HTTP-only, secure cookie. Dashboard APIs require a valid staff session. Emergency lockdown controls are restricted to approved staff/admin accounts.

## Discord bot setup
Enable Server Members Intent and Message Content Intent in the Developer Portal. Give the bot View Audit Log, Moderate Members, Manage Messages, Manage Channels, View Channels and Send Messages. Keep the bot's role above the roles it may timeout.

## Slash commands
- `/security-setup`
- `/security-status`
- `/lockdown action:lock`
- `/lockdown action:unlock`

## Safety
Anti-nuke monitoring alerts and attempts to timeout the suspected executor; it does not automatically ban users or delete roles. Lockdown changes @everyone's Send Messages permission in text and announcement channels. Test in a private server before relying on automated moderation.