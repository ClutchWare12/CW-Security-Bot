require("dotenv").config();
const crypto = require("node:crypto");
const path = require("node:path");
const express = require("express");
const { Client, GatewayIntentBits, Partials, REST, Routes, SlashCommandBuilder, PermissionFlagsBits, AuditLogEvent, EmbedBuilder, ChannelType } = require("discord.js");

const required = ["BOT_TOKEN", "CLIENT_ID", "GUILD_ID"];
for (const key of required) if (!process.env[key]) { console.error("Missing " + key); process.exit(1); }
const trusted = new Set((process.env.OWNER_IDS || "").split(",").map(x => x.trim()).filter(Boolean));
const logId = process.env.LOG_CHANNEL_ID || "";
const client = new Client({ intents: [GatewayIntentBits.Guilds, GatewayIntentBits.GuildMembers, GatewayIntentBits.GuildModeration, GatewayIntentBits.GuildMessages, GatewayIntentBits.MessageContent], partials: [Partials.Channel, Partials.Message, Partials.GuildMember] });
const spam = new Map(), actions = new Map(), locked = new Map();
const alertHistory = [];
let alerts = 0, lastAlert = "None";

const embed = (title, description, color = 0x8B5CF6) => new EmbedBuilder().setColor(color).setTitle(title).setDescription(description).setTimestamp();
async function log(guild, e) { const ch = logId ? await guild.channels.fetch(logId).catch(() => null) : guild.systemChannel; if (ch?.isTextBased()) await ch.send({ embeds: [e] }).catch(() => {}); }
async function alert(guild, title, description, color = 0xEF4444) {
  alerts++; lastAlert = new Date().toISOString();
  alertHistory.push({ title, description, time: lastAlert });
  if (alertHistory.length > 100) alertHistory.shift();
  console.warn("[CW SECURITY] " + title + ": " + description);
  await log(guild, embed("CW Security • " + title, description, color));
}
function safe(id) { return trusted.has(id) || id === client.user?.id; }
async function executor(guild, type) { await new Promise(r => setTimeout(r, 900)); const logs = await guild.fetchAuditLogs({ type, limit: 3 }).catch(() => null); return logs?.entries.find(e => Date.now() - e.createdTimestamp < 15000)?.executor || null; }
async function watch(guild, type, label, limit) {
  const user = await executor(guild, type);
  if (!user || user.bot || safe(user.id)) return;
  const key = guild.id + ":" + user.id + ":" + type, now = Date.now();
  const recent = (actions.get(key) || []).filter(t => now - t < 10000); recent.push(now); actions.set(key, recent);
  if (recent.length < limit) return;
  const member = await guild.members.fetch(user.id).catch(() => null);
  if (member?.moderatable) await member.timeout(3600000, "CW Security: suspicious destructive-action burst").catch(() => {});
  await alert(guild, "Possible nuke activity", "Action: " + label + "\nExecutor: " + user.tag + " (" + user.id + ")\n" + recent.length + " actions in 10 seconds. Attempted 1-hour timeout: " + Boolean(member?.moderatable));
}

async function setGuildLockdown(guild, action) {
  const channels = await guild.channels.fetch();
  let changed = 0;
  for (const c of channels.values()) {
    if (!c || ![ChannelType.GuildText, ChannelType.GuildAnnouncement].includes(c.type)) continue;
    const everyone = guild.roles.everyone;
    if (action === "lock") {
      if (!locked.has(c.id)) {
        const ow = c.permissionOverwrites.cache.get(everyone.id);
        const previous = ow?.allow.has(PermissionFlagsBits.SendMessages) ? true : ow?.deny.has(PermissionFlagsBits.SendMessages) ? false : null;
        locked.set(c.id, previous);
      }
      const ok = await c.permissionOverwrites.edit(everyone, { SendMessages: false }, { reason: "CW Security emergency lockdown" }).then(() => true).catch(() => false);
      if (ok) changed++;
    } else {
      if (!locked.has(c.id)) continue;
      const previous = locked.get(c.id);
      const ok = await c.permissionOverwrites.edit(everyone, { SendMessages: previous }, { reason: "CW Security lockdown lifted" }).then(() => true).catch(() => false);
      if (ok) { changed++; locked.delete(c.id); }
    }
  }
  return changed;
}

client.on("channelDelete", c => watch(c.guild, AuditLogEvent.ChannelDelete, "Channel deletion", 3));
client.on("roleDelete", r => watch(r.guild, AuditLogEvent.RoleDelete, "Role deletion", 3));
client.on("guildBanAdd", b => watch(b.guild, AuditLogEvent.MemberBanAdd, "Member bans", 4));
client.on("guildMemberRemove", m => watch(m.guild, AuditLogEvent.MemberKick, "Member kicks", 5));
client.on("webhookUpdate", async c => { const user = await executor(c.guild, AuditLogEvent.WebhookCreate); if (user && !safe(user.id)) await alert(c.guild, "Webhook change", "A webhook change was detected in #" + c.name + " by " + user.tag + ".", 0xF59E0B); });
client.on("guildMemberAdd", async m => { if (Date.now() - m.user.createdTimestamp < 3 * 86400000) await alert(m.guild, "New account joined", m.user.tag + " (" + m.id + ") has an account younger than 3 days.", 0xF59E0B); });
const scam = [/discord(?:app)?\.com\/invite\//i, /free[\W_]*(nitro|gift)/i, /(steam|roblox)[\W_]*(gift|verify|free)/i, /discord[\W_]*(support|staff)[\W_]*(verify|claim)/i];
client.on("messageCreate", async m => {
  if (!m.guild || m.author.bot) return;
  const key = m.guild.id + ":" + m.author.id, now = Date.now();
  const recent = (spam.get(key) || []).filter(t => now - t < 7000); recent.push(now); spam.set(key, recent);
  const privileged = m.member?.permissions.has(PermissionFlagsBits.ManageMessages) || safe(m.author.id);
  if (!privileged && recent.length >= 7) { await m.member?.timeout(60000, "CW Security: message flood").catch(() => {}); await alert(m.guild, "Message flood", m.author.tag + " sent " + recent.length + " messages in 7 seconds."); spam.set(key, []); return; }
  if (!privileged && scam.some(p => p.test(m.content))) { await m.delete().catch(() => {}); await alert(m.guild, "Suspicious message removed", "A scam / invite pattern from " + m.author.tag + " was removed in #" + m.channel.name + ".", 0xF59E0B); }
});

const commands = [
  new SlashCommandBuilder().setName("security-setup").setDescription("Show security setup checklist").setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder().setName("security-status").setDescription("Show security status").setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),
  new SlashCommandBuilder().setName("lockdown").setDescription("Lock or unlock text channels").addStringOption(o => o.setName("action").setDescription("Choose lock or unlock").setRequired(true).addChoices({ name: "Lock", value: "lock" }, { name: "Unlock", value: "unlock" })).setDefaultMemberPermissions(PermissionFlagsBits.Administrator)
].map(c => c.toJSON());

client.on("interactionCreate", async i => {
  if (!i.isChatInputCommand()) return;
  if (i.commandName === "security-setup") return i.reply({ ephemeral: true, embeds: [embed("CW Security setup", "Protection active: anti-spam, suspicious-message checks, anti-nuke monitoring and new-account alerts.\n\nSet LOG_CHANNEL_ID in Render to your private log channel and OWNER_IDS to trusted user IDs.\n\nRequired bot permissions: View Audit Log, Moderate Members, Manage Messages, Manage Channels, View Channels and Send Messages. Keep the bot role above roles it may timeout.")] });
  if (i.commandName === "security-status") return i.reply({ ephemeral: true, embeds: [embed("CW Security status", "Status: Online\nGuild: " + i.guild.name + "\nAlerts this session: " + alerts + "\nLast alert: " + lastAlert + "\nAnti-spam: Active\nScam checks: Active\nAnti-nuke monitoring: Active\nManual lockdown: Available", 0x22C55E)] });
  if (i.commandName === "lockdown") {
    if (!i.memberPermissions?.has(PermissionFlagsBits.Administrator)) return i.reply({ ephemeral: true, content: "Administrator permission required." });
    const action = i.options.getString("action", true);
    await i.deferReply({ ephemeral: true });
    const changed = await setGuildLockdown(i.guild, action);
    await i.editReply({ embeds: [embed(action === "lock" ? "Server lockdown enabled" : "Lockdown lifted", "Updated " + changed + " text channels.", action === "lock" ? 0xEF4444 : 0x22C55E)] });
    await alert(i.guild, "Manual lockdown " + action, "Triggered by " + i.user.tag + ". Updated " + changed + " channels.", 0xF59E0B);
  }
});

function startDashboard() {
  const app = express();
  app.set("trust proxy", 1);
  app.use(express.json({ limit: "10kb" }));
  const sessionSecret = process.env.DASHBOARD_SESSION_SECRET || "";
  const dashboardUser = process.env.DASHBOARD_USERNAME || "";
  const dashboardPassword = process.env.DASHBOARD_PASSWORD || "";
  const cookieName = "cw_staff_session";
  const attempts = new Map();

  function sign(value) { return crypto.createHmac("sha256", sessionSecret).update(value).digest("hex"); }
  function makeSession() { const payload = String(Date.now() + 8 * 60 * 60 * 1000) + "." + crypto.randomBytes(18).toString("hex"); return payload + "." + sign(payload); }
  function validSession(req) {
    if (!sessionSecret) return false;
    const raw = (req.headers.cookie || "").split(";").map(x => x.trim()).find(x => x.startsWith(cookieName + "="))?.slice(cookieName.length + 1);
    if (!raw) return false;
    const parts = raw.split("."), payload = parts.slice(0, 2).join(".");
    if (parts.length !== 3 || !/^\d+$/.test(parts[0]) || Number(parts[0]) < Date.now()) return false;
    const expected = sign(payload), actual = parts[2];
    return actual.length === expected.length && crypto.timingSafeEqual(Buffer.from(actual), Buffer.from(expected));
  }
  function sameOrigin(req, res, next) {
    const origin = req.get("origin");
    if (origin) {
      try { if (new URL(origin).host !== req.get("host")) return res.status(403).json({ error: "Cross-origin request blocked." }); }
      catch { return res.status(403).json({ error: "Invalid request origin." }); }
    }
    next();
  }
  function auth(req, res, next) { if (!validSession(req)) return res.status(401).json({ error: "Staff login required." }); next(); }
  app.get("/healthz", (_req, res) => res.status(200).send("CW Security online"));
  app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "dashboard.html")));
  app.post("/api/login", sameOrigin, (req, res) => {
    if (!dashboardUser || !dashboardPassword || sessionSecret.length < 32) return res.status(503).json({ error: "Dashboard login is not configured. Add the three dashboard environment variables in Render." });
    const ip = req.ip || "unknown", now = Date.now(), recent = (attempts.get(ip) || []).filter(t => now - t < 10 * 60 * 1000);
    if (recent.length >= 8) return res.status(429).json({ error: "Too many sign-in attempts. Try again in 10 minutes." });
    const username = String(req.body?.username || ""), password = String(req.body?.password || "");
    const equal = (a, b) => { const aa = Buffer.from(a), bb = Buffer.from(b); return aa.length === bb.length && crypto.timingSafeEqual(aa, bb); };
    if (!equal(username, dashboardUser) || !equal(password, dashboardPassword)) {
      recent.push(now); attempts.set(ip, recent);
      return res.status(401).json({ error: "Incorrect username or password." });
    }
    attempts.delete(ip);
    res.cookie(cookieName, makeSession(), { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "strict", maxAge: 8 * 60 * 60 * 1000, path: "/" });
    return res.json({ ok: true });
  });
  app.post("/api/logout", sameOrigin, auth, (_req, res) => { res.clearCookie(cookieName, { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "strict", path: "/" }); res.json({ ok: true }); });
  app.get("/api/status", auth, async (_req, res) => {
    const guild = client.guilds.cache.get(process.env.GUILD_ID) || await client.guilds.fetch(process.env.GUILD_ID).catch(() => null);
    res.json({ online: client.isReady(), alertsCount: alerts, lastAlert, guild: guild ? { id: guild.id, name: guild.name, memberCount: guild.memberCount } : null });
  });
  app.get("/api/alerts", auth, (_req, res) => res.json({ alerts: alertHistory }));
  app.post("/api/lockdown", sameOrigin, auth, async (req, res) => {
    const action = req.body?.action;
    if (!["lock", "unlock"].includes(action)) return res.status(400).json({ error: "Choose lock or unlock." });
    const guild = client.guilds.cache.get(process.env.GUILD_ID);
    if (!guild || !client.isReady()) return res.status(503).json({ error: "Discord bot is not connected." });
    try {
      const changed = await setGuildLockdown(guild, action);
      await alert(guild, "Dashboard lockdown " + action, "Triggered from the CW Security Dashboard. Updated " + changed + " text channels.", 0xF59E0B);
      res.json({ ok: true, message: (action === "lock" ? "Lockdown enabled. " : "Lockdown lifted. ") + changed + " channels updated." });
    } catch (error) { console.error("Dashboard lockdown failed:", error); res.status(500).json({ error: "Could not complete lockdown. Check bot permissions." }); }
  });
  const port = Number(process.env.PORT || 3000);
  app.listen(port, "0.0.0.0", () => console.log("CW Security Dashboard listening on port " + port));
}

client.once("ready", async () => {
  console.log("CW SECURITY BOT ONLINE as " + client.user.tag);
  const rest = new REST({ version: "10" }).setToken(process.env.BOT_TOKEN);
  try { await rest.put(Routes.applicationGuildCommands(process.env.CLIENT_ID, process.env.GUILD_ID), { body: commands }); console.log("CW Security slash commands registered."); }
  catch (e) { console.error("Command registration failed:", e); }
  client.user.setActivity("ClutchWare Security");
});
client.on("error", e => console.error("Discord client error:", e));
process.on("unhandledRejection", e => console.error("Unhandled rejection:", e));
startDashboard();
client.login(process.env.BOT_TOKEN);
