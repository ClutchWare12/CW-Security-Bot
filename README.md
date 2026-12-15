# 🛡️ CW Security Bot

ClutchWare Discord security bot, ready for Render deployment.

## Included protection
- Message flood detection and temporary timeouts
- Detection and removal of selected suspicious invite / scam-pattern messages
- Anti-nuke monitoring for channel deletions, role deletions, mass bans and kicks
- Alerts for Discord accounts younger than 3 days
- Administrator-only manual lockdown and unlock
- Security setup and status slash commands

## Render environment variables
- `BOT_TOKEN` — bot token; keep it private
- `CLIENT_ID` — `1582449207896444990`
- `GUILD_ID` — ClutchWare server ID
- `LOG_CHANNEL_ID` — private security log channel ID
- `OWNER_IDS` — trusted Discord user IDs, separated by commas

Build command: `npm install`
Start command: `npm start`
Runtime: Node 20 or newer.

## Discord setup
Enable Server Members Intent and Message Content Intent in the Developer Portal. Give the bot View Audit Log, Moderate Members, Manage Messages, Manage Channels, View Channels and Send Messages. Keep the bot's role above the roles it may timeout.

## Slash commands
- `/security-setup`
- `/security-status`
- `/lockdown action:lock`
- `/lockdown action:unlock`

## Safety
Anti-nuke monitoring alerts and attempts to timeout the suspected executor; it does not automatically ban users or delete roles. Lockdown is administrator-only. Test in a private server before relying on automated moderation. Configure a private log channel and trusted IDs before production use.
