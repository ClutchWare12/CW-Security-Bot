require("dotenv").config();
const crypto = require("node:crypto");
const path = require("node:path");
const fs = require("node:fs");
const express = require("express");
const { Client, GatewayIntentBits, Partials, REST, Routes, SlashCommandBuilder, PermissionFlagsBits, AuditLogEvent, EmbedBuilder, ChannelType } = require("discord.js");

const required = ["BOT_TOKEN", "CLIENT_ID", "GUILD_ID"];
for (const key of required) if (!process.env[key]) { console.error("Missing " + key); process.exit(1); }
const trusted = new Set((process.env.OWNER_IDS || "").split(",").map(x => x.trim()).filter(Boolean));
const logId = process.env.LOG_CHANNEL_ID || "";
const client = new Client({ intents: [GatewayIntentBits.Guilds, GatewayIntentBits.GuildMembers, GatewayIntentBits.GuildModeration, GatewayIntentBits.GuildMessages, GatewayIntentBits.MessageContent], partials: [Partials.Channel, Partials.Message, Partials.GuildMember] });
const spam = new Map(), actions = new Map(), locked = new Map();
const alertHistory = [];
const raidJoins=[];let lastRaidAlert=0;
const inGuild=g=>g?.id===process.env.GUILD_ID;
const lockdownFile=path.join(__dirname,"cw-lockdown.json");
try{for(const [id,value] of JSON.parse(fs.readFileSync(lockdownFile,"utf8")))if(/^\d{17,20}$/.test(id)&&[true,false,null].includes(value))locked.set(id,value)}catch{}
function saveLockdown(){fs.writeFileSync(lockdownFile+".tmp",JSON.stringify([...locked]));fs.renameSync(lockdownFile+".tmp",lockdownFile)}
setInterval(()=>{const now=Date.now();for(const map of [spam,actions])for(const [key,times] of map)if(!times.some(t=>now-t<60000))map.delete(key)},60000).unref();

const SECURITY_SETTINGS_FILE = path.join(__dirname, "cw-security-settings.json");
function loadSecuritySettings() {
  try { return JSON.parse(fs.readFileSync(SECURITY_SETTINGS_FILE,"utf8")); } catch { return {}; }
}
const savedSettings=loadSecuritySettings();
const securitySettings={antiSpam:savedSettings.antiSpam!==false,antiScam:savedSettings.antiScam!==false,antiNuke:savedSettings.antiNuke!==false,antiLink:savedSettings.antiLink===true,antiInvite:savedSettings.antiInvite!==false};
function saveSecuritySettings() { fs.writeFileSync(SECURITY_SETTINGS_FILE,JSON.stringify(securitySettings,null,2)); }
let alerts = 0, lastAlert = "None";

const embed = (title, description, color = 0x168DFF) => new EmbedBuilder().setColor(color).setTitle(title).setDescription(description).setTimestamp();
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
  if (!inGuild(guild)||!securitySettings.antiNuke) return;
  const user = await executor(guild, type);
  if (!user || safe(user.id) || user.id===guild.ownerId) return;
  const key = guild.id + ":" + user.id + ":" + type, now = Date.now();
  const recent = (actions.get(key) || []).filter(t => now - t < 10000); recent.push(now); actions.set(key, recent);
  if (recent.length < limit) return;
  const member = await guild.members.fetch(user.id).catch(() => null);
  if (member?.moderatable) await member.timeout(3600000, "CW Security: suspicious destructive-action burst").catch(() => {});
  await alert(guild, "Possible nuke activity", "Action: " + label + "\nExecutor: " + user.tag + " (" + user.id + ")\n" + recent.length + " actions in 10 seconds. Attempted 1-hour timeout: " + Boolean(member?.moderatable));
}

async function setGuildLockdown(guild, action) {
  if(!inGuild(guild))throw Error("Wrong guild");
  const channels = await guild.channels.fetch();
  let changed = 0;
  for (const c of channels.values()) {
    if (!c || ![ChannelType.GuildText, ChannelType.GuildAnnouncement].includes(c.type)) continue;
    const everyone = guild.roles.everyone;
    if (action === "lock") {
      if (!locked.has(c.id)) {
        const ow = c.permissionOverwrites.cache.get(everyone.id);
        const previous = ow?.allow.has(PermissionFlagsBits.SendMessages) ? true : ow?.deny.has(PermissionFlagsBits.SendMessages) ? false : null;
        locked.set(c.id, previous);saveLockdown();
      }
      const ok = await c.permissionOverwrites.edit(everyone, { SendMessages: false }, { reason: "CW Security emergency lockdown" }).then(() => true).catch(() => false);
      if (ok) changed++;
    } else {
      if (!locked.has(c.id)) continue;
      const previous = locked.get(c.id);
      const ok = await c.permissionOverwrites.edit(everyone, { SendMessages: previous }, { reason: "CW Security lockdown lifted" }).then(() => true).catch(() => false);
      if (ok) { changed++; locked.delete(c.id);saveLockdown(); }
    }
  }
  return changed;
}

client.on("channelDelete", c => watch(c.guild, AuditLogEvent.ChannelDelete, "Channel deletion", 3));
client.on("roleDelete", r => watch(r.guild, AuditLogEvent.RoleDelete, "Role deletion", 3));
client.on("guildBanAdd", b => watch(b.guild, AuditLogEvent.MemberBanAdd, "Member bans", 4));
client.on("guildMemberRemove", m => watch(m.guild, AuditLogEvent.MemberKick, "Member kicks", 5));
client.on("webhookUpdate", async c => { if(!inGuild(c.guild))return; const user = await executor(c.guild, AuditLogEvent.WebhookCreate); if (user && !safe(user.id)) await alert(c.guild, "Webhook change", "A webhook change was detected in #" + c.name + " by " + user.tag + ".", 0xF59E0B); });
client.on("guildMemberAdd", async m => { if(!inGuild(m.guild))return; const now=Date.now();raidJoins.push(now);while(raidJoins[0]<now-15000)raidJoins.shift();if(raidJoins.length>=8&&now-lastRaidAlert>60000){lastRaidAlert=now;await alert(m.guild,"Join surge detected",raidJoins.length+" joins in 15 seconds. Review new members.",0xF59E0B);} if (Date.now() - m.user.createdTimestamp < 3 * 86400000) await alert(m.guild, "New account joined", m.user.tag + " (" + m.id + ") has an account younger than 3 days.", 0xF59E0B); });
const scam = [/discord(?:app)?\.com\/invite\//i, /free[\W_]*(nitro|gift)/i, /(steam|roblox)[\W_]*(gift|verify|free)/i, /discord[\W_]*(support|staff)[\W_]*(verify|claim)/i];
client.on("messageCreate", async m => {
  if (!inGuild(m.guild) || m.author.bot) return;
  const key = m.guild.id + ":" + m.author.id, now = Date.now();
  const recent = (spam.get(key) || []).filter(t => now - t < 7000); recent.push(now); spam.set(key, recent);
  const privileged = m.member?.permissions.has(PermissionFlagsBits.ManageMessages) || safe(m.author.id);
  if (securitySettings.antiSpam && !privileged && recent.length >= 7) { await m.member?.timeout(60000, "CW Security: message flood").catch(() => {}); await alert(m.guild, "Message flood", m.author.tag + " sent " + recent.length + " messages in 7 seconds."); spam.set(key, []); return; }
  if (!privileged && securitySettings.antiInvite && /(?:discord\.gg\/|discord(?:app)?\.com\/invite\/)/i.test(m.content)) { await m.delete().catch(() => {}); await alert(m.guild, "Invite link removed", "A Discord invite from " + m.author.tag + " was removed in #" + m.channel.name + ".", 0xF59E0B); return; }
  if (!privileged && securitySettings.antiLink && /https?:\/\//i.test(m.content)) { await m.delete().catch(() => {}); await alert(m.guild, "External link removed", "A link from " + m.author.tag + " was removed in #" + m.channel.name + ".", 0xF59E0B); return; }
  if (securitySettings.antiScam && !privileged && scam.some(p => p.test(m.content))) { await m.delete().catch(() => {}); await alert(m.guild, "Suspicious message removed", "A scam / invite pattern from " + m.author.tag + " was removed in #" + m.channel.name + ".", 0xF59E0B); }
});

const commands = [
  new SlashCommandBuilder().setName("security-setup").setDescription("Show security setup checklist").setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder().setName("security-status").setDescription("Show security status").setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),
  new SlashCommandBuilder().setName("lockdown").setDescription("Lock or unlock text channels").addStringOption(o => o.setName("action").setDescription("Choose lock or unlock").setRequired(true).addChoices({ name: "Lock", value: "lock" }, { name: "Unlock", value: "unlock" })).setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder().setName("timeout").setDescription("Timeout a member").addUserOption(o => o.setName("user").setDescription("Member to timeout").setRequired(true)).addIntegerOption(o => o.setName("minutes").setDescription("Duration in minutes (1–10080)").setMinValue(1).setMaxValue(10080).setRequired(true)).addStringOption(o => o.setName("reason").setDescription("Reason for the timeout").setMaxLength(400)).setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),
  new SlashCommandBuilder().setName("untimeout").setDescription("Remove a member timeout").addUserOption(o => o.setName("user").setDescription("Member to untimeout").setRequired(true)).addStringOption(o => o.setName("reason").setDescription("Reason").setMaxLength(400)).setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),
  new SlashCommandBuilder().setName("kick").setDescription("Kick a member from the server").addUserOption(o => o.setName("user").setDescription("Member to kick").setRequired(true)).addStringOption(o => o.setName("reason").setDescription("Reason").setMaxLength(400)).setDefaultMemberPermissions(PermissionFlagsBits.KickMembers),
  new SlashCommandBuilder().setName("ban").setDescription("Ban a member from the server").addUserOption(o => o.setName("user").setDescription("Member to ban").setRequired(true)).addStringOption(o => o.setName("reason").setDescription("Reason").setMaxLength(400)).addIntegerOption(o => o.setName("delete_days").setDescription("Delete recent message history (0–7 days)").setMinValue(0).setMaxValue(7)).setDefaultMemberPermissions(PermissionFlagsBits.BanMembers),
  new SlashCommandBuilder().setName("purge").setDescription("Bulk delete recent messages").addIntegerOption(o => o.setName("amount").setDescription("Number of messages (1–100)").setMinValue(1).setMaxValue(100).setRequired(true)).setDefaultMemberPermissions(PermissionFlagsBits.ManageMessages),
  new SlashCommandBuilder().setName("slowmode").setDescription("Set this channel's slowmode").addIntegerOption(o => o.setName("seconds").setDescription("Delay in seconds (0–21600)").setMinValue(0).setMaxValue(21600).setRequired(true)).setDefaultMemberPermissions(PermissionFlagsBits.ManageChannels),
  new SlashCommandBuilder().setName("security-report").setDescription("View the latest ClutchWare security alerts").setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),
  new SlashCommandBuilder().setName("security-logs").setDescription("View recent security log events").setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),
  new SlashCommandBuilder().setName("warn").setDescription("Issue a formal warning to a member").addUserOption(o=>o.setName("user").setDescription("Member to warn").setRequired(true)).addStringOption(o=>o.setName("reason").setDescription("Reason for warning").setRequired(true).setMaxLength(400)).setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),
  new SlashCommandBuilder().setName("warnings").setDescription("View a member's warning history").addUserOption(o=>o.setName("user").setDescription("Member to inspect").setRequired(true)).setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),
  new SlashCommandBuilder().setName("clear-warnings").setDescription("Clear a member's warning history").addUserOption(o=>o.setName("user").setDescription("Member whose warnings to clear").setRequired(true)).setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder().setName("unban").setDescription("Remove a server ban by user ID").addStringOption(o=>o.setName("user_id").setDescription("Discord user ID").setRequired(true)).addStringOption(o=>o.setName("reason").setDescription("Reason for unban").setMaxLength(400)).setDefaultMemberPermissions(PermissionFlagsBits.BanMembers),
  new SlashCommandBuilder().setName("security-config").setDescription("View the active ClutchWare security configuration").setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild),
  new SlashCommandBuilder().setName("security-clear-alerts").setDescription("Clear this session's alert history").setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder().setName("anti-spam").setDescription("Enable or disable anti-spam protection").addStringOption(o=>o.setName("state").setDescription("Protection state").setRequired(true).addChoices({name:"Enable",value:"on"},{name:"Disable",value:"off"})).setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder().setName("anti-scam").setDescription("Enable or disable scam message filtering").addStringOption(o=>o.setName("state").setDescription("Protection state").setRequired(true).addChoices({name:"Enable",value:"on"},{name:"Disable",value:"off"})).setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder().setName("anti-nuke").setDescription("Enable or disable anti-nuke monitoring").addStringOption(o=>o.setName("state").setDescription("Protection state").setRequired(true).addChoices({name:"Enable",value:"on"},{name:"Disable",value:"off"})).setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder().setName("anti-raid").setDescription("Enable or disable destructive-action raid monitoring").addStringOption(o=>o.setName("state").setDescription("Protection state").setRequired(true).addChoices({name:"Enable",value:"on"},{name:"Disable",value:"off"})).setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder().setName("anti-link").setDescription("Enable or disable external link filtering").addStringOption(o=>o.setName("state").setDescription("Protection state").setRequired(true).addChoices({name:"Enable",value:"on"},{name:"Disable",value:"off"})).setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder().setName("anti-invite").setDescription("Enable or disable Discord invite filtering").addStringOption(o=>o.setName("state").setDescription("Protection state").setRequired(true).addChoices({name:"Enable",value:"on"},{name:"Disable",value:"off"})).setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
].map(c => c.toJSON());

const WARNINGS_FILE = process.env.WARNINGS_FILE || path.join(__dirname, "cw-warnings.json");
function readWarnings() { try { const value=JSON.parse(fs.readFileSync(WARNINGS_FILE,"utf8")); return value && typeof value==="object" ? value : {}; } catch { return {}; } }
function writeWarnings(value) { fs.writeFileSync(WARNINGS_FILE,JSON.stringify(value,null,2)); }

client.on("interactionCreate", async i => {
  if (!i.isChatInputCommand()||!inGuild(i.guild)) return;
  if (["warn","warnings","clear-warnings","unban"].includes(i.commandName)) {
    const isWarn = i.commandName === "warn";
    const isWarnings = i.commandName === "warnings";
    const isClear = i.commandName === "clear-warnings";
    const isUnban = i.commandName === "unban";
    const required = isClear ? PermissionFlagsBits.Administrator : isUnban ? PermissionFlagsBits.BanMembers : PermissionFlagsBits.ModerateMembers;
    if (!i.memberPermissions?.has(required)) return i.reply({content:"You don't have permission to use this command.",ephemeral:true});
    if (isUnban) {
      const userId=i.options.getString("user_id",true).trim();
      if (!/^\d{17,20}$/.test(userId)) return i.reply({content:"Enter a valid Discord user ID.",ephemeral:true});
      const reason=i.options.getString("reason") || "No reason provided";
      try { await i.guild.members.unban(userId,reason+" • Moderator: "+i.user.tag); await alert(i.guild,"Member unbanned","Moderator: "+i.user.tag+"\nUser ID: "+userId+"\nReason: "+reason,0x22C55E); return i.reply({content:"💜 Unbanned user ID "+userId+".",ephemeral:true}); }
      catch { return i.reply({content:"Could not unban that ID. Check whether the user is currently banned and whether I have Ban Members permission.",ephemeral:true}); }
    }
    const user=i.options.getUser("user",true), key=i.guildId+":"+user.id, store=readWarnings();
    if (isClear) { const count=(store[key]||[]).length; delete store[key]; writeWarnings(store); await alert(i.guild,"Warnings cleared",i.user.tag+" cleared "+count+" warning(s) for "+user.tag+".",0x22C55E); return i.reply({content:"💜 Cleared "+count+" warning(s) for "+user+".",ephemeral:true}); }
    if (isWarnings) { const list=store[key]||[]; const desc=list.slice(-10).reverse().map((w,n)=>"**"+(n+1)+".** "+w.reason+"\nBy <@"+w.moderator+"> • <t:"+Math.floor(new Date(w.date).getTime()/1000)+":R>").join("\n\n"); return i.reply({embeds:[embed("Warning history • "+user.tag,desc||"No warnings recorded.")],ephemeral:true}); }
    const reason=i.options.getString("reason",true);
    if (user.bot || user.id===i.user.id) return i.reply({content:"You cannot warn yourself or a bot.",ephemeral:true});
    if (!store[key]) store[key]=[];
    store[key].push({reason,moderator:i.user.id,date:new Date().toISOString()});
    writeWarnings(store);
    await alert(i.guild,"Member warned", "Moderator: "+i.user.tag+"\nMember: "+user.tag+" ("+user.id+")\nReason: "+reason,0xF59E0B);
    return i.reply({embeds:[embed("⚠️ Member warning issued",user+" has received a formal warning.\n**Reason:** "+reason)],ephemeral:true});
  }
  if (["anti-spam","anti-scam","anti-nuke","anti-raid","anti-link","anti-invite"].includes(i.commandName)) {
    if (!i.memberPermissions?.has(PermissionFlagsBits.Administrator)) return i.reply({content:"Administrator permission is required.",ephemeral:true});
    const enabled=i.options.getString("state",true)==="on";
    const setting=({"anti-spam":"antiSpam","anti-scam":"antiScam","anti-nuke":"antiNuke","anti-raid":"antiNuke","anti-link":"antiLink","anti-invite":"antiInvite"})[i.commandName];
    securitySettings[setting]=enabled;
    saveSecuritySettings();
    return i.reply({content:"💜 "+i.commandName+" protection is now **"+(enabled?"ENABLED":"DISABLED")+"**. This setting is saved on the host.",ephemeral:true});
  }
  if (i.commandName === "security-config") {
    const report = [
      "**Message flood protection:** "+(securitySettings.antiSpam?"Active":"Disabled")+" (7 messages / 7 seconds; 60-second timeout)",
      "**Scam pattern filter:** "+(securitySettings.antiScam?"Active":"Disabled")+" (suspicious Nitro, gift, impersonation and invite patterns)",
      "**Discord invite filter:** "+(securitySettings.antiInvite?"Active":"Disabled"),
      "**External link filter:** "+(securitySettings.antiLink?"Active":"Disabled"),
      "**Anti-nuke monitoring:** "+(securitySettings.antiNuke?"Active":"Disabled")+" (channel deletes, role deletes, bans and kicks)",
      "**New-account alert:** Active (accounts younger than 3 days)",
      "**Webhook change alert:** Active",
      "**Emergency lockdown:** Available through /lockdown",
      "**Alert destination:** " + (logId ? "<#" + logId + ">" : "Server system channel"),
      "**Trusted owner IDs:** " + trusted.size,
      "",
      "Some detections are pattern-based and are not a guarantee against every scam or raid."
    ].join("\n");
    return i.reply({ephemeral:true,embeds:[embed("CW SECURITY CONFIGURATION",report,0x168DFF)]});
  }
  if (i.commandName === "security-clear-alerts") {
    if(!i.memberPermissions?.has(PermissionFlagsBits.Administrator))return i.reply({content:"Administrator required.",ephemeral:true});
    const removed=alertHistory.length;
    alertHistory.length=0;
    alerts=0;
    lastAlert="None";
    return i.reply({content:"💜 Cleared "+removed+" security alert(s) from this bot session. This does not delete Discord messages in the log channel.",ephemeral:true});
  }
  if (i.commandName === "security-setup") return i.reply({ ephemeral: true, embeds: [embed("CW Security setup", "Protection active: anti-spam, suspicious-message checks, anti-nuke monitoring and new-account alerts.\n\nSet LOG_CHANNEL_ID in Render to your private log channel and OWNER_IDS to trusted user IDs.\n\nRequired bot permissions: View Audit Log, Moderate Members, Manage Messages, Manage Channels, View Channels and Send Messages. Keep the bot role above roles it may timeout.")] });
  if (i.commandName === "security-status") return i.reply({ ephemeral: true, embeds: [embed("CW Security status", "Status: Online\nGuild: " + i.guild.name + "\nAlerts this session: " + alerts + "\nLast alert: " + lastAlert + "\nAnti-spam: Active\nScam checks: Active\nAnti-nuke monitoring: Active\nManual lockdown: Available", 0x22C55E)] });
  if (["security-report", "security-logs"].includes(i.commandName)) {
    const recent = alertHistory.slice(-15).reverse();
    const description = recent.map((item, index) => {
      const timestamp = Math.floor(new Date(item.time).getTime() / 1000);
      return "**" + (index + 1) + ". " + String(item.title).slice(0, 150) + "**\n" +
        String(item.description).slice(0, 350) + "\n<t:" + timestamp + ":R>";
    }).join("\n\n");
    const report = embed("Recent security events", description || "No security alerts have been recorded during this bot session.");
    report.setFooter({ text: "CLUTCHWARE SECURITY • Latest 15 events • Session-only history" });
    return i.reply({ ephemeral: true, embeds: [report] });
  }
  if (["timeout", "untimeout", "kick", "ban", "purge", "slowmode"].includes(i.commandName)) {
    const command = i.commandName;
    const requiredPermission = {
      timeout: PermissionFlagsBits.ModerateMembers,
      untimeout: PermissionFlagsBits.ModerateMembers,
      kick: PermissionFlagsBits.KickMembers,
      ban: PermissionFlagsBits.BanMembers,
      purge: PermissionFlagsBits.ManageMessages,
      slowmode: PermissionFlagsBits.ManageChannels
    }[command];
    if (!i.memberPermissions?.has(requiredPermission)) return i.reply({ content: "You don't have permission to use this command.", ephemeral: true });
    await i.deferReply({ ephemeral: true });
    try {
      if (command === "purge") {
        const amount = i.options.getInteger("amount", true);
        const deleted = await i.channel.bulkDelete(amount, true);
        await i.editReply("💜 Deleted " + deleted.size + " recent messages. Messages older than 14 days cannot be bulk-deleted.");
        await alert(i.guild, "Messages purged", i.user.tag + " deleted " + deleted.size + " messages in #" + i.channel.name + ".", 0x168DFF);
        return;
      }
      if (command === "slowmode") {
        const seconds = i.options.getInteger("seconds", true);
        await i.channel.setRateLimitPerUser(seconds, "CW Security slowmode set by " + i.user.tag);
        await i.editReply(seconds ? "💜 Slowmode set to " + seconds + " seconds." : "💜 Slowmode disabled.");
        await alert(i.guild, "Slowmode changed", i.user.tag + " set #" + i.channel.name + " slowmode to " + seconds + " seconds.", 0x168DFF);
        return;
      }
      const user = i.options.getUser("user", true);
      const reason = (i.options.getString("reason") || "No reason provided").slice(0, 400);
      if (user.id === i.user.id) return i.editReply("You cannot apply this action to yourself.");
      if (user.id === client.user.id) return i.editReply("I cannot apply this action to myself.");
      const member = await i.guild.members.fetch(user.id).catch(() => null);
      if(safe(user.id)||user.id===i.guild.ownerId)return i.editReply("Protected member.");
      if(member&&i.user.id!==i.guild.ownerId&&i.member.roles.highest.comparePositionTo(member.roles.highest)<=0)return i.editReply("You cannot moderate a member with an equal or higher role.");
      if (command === "ban") {
        const days = i.options.getInteger("delete_days") || 0;
        await i.guild.members.ban(user.id, { reason: reason + " • Moderator: " + i.user.tag, deleteMessageSeconds: days * 86400 });
        await i.editReply("💜 Banned **" + user.tag + "**. Reason: " + reason);
      } else {
        if (!member) return i.editReply("That user is not currently a member of this server.");
        if (!member.manageable) return i.editReply("I cannot moderate that member. Check my role position and permissions.");
        if (command === "timeout") {
          const minutes = i.options.getInteger("minutes", true);
          await member.timeout(minutes * 60000, reason + " • Moderator: " + i.user.tag);
          await i.editReply("💜 Timed out **" + user.tag + "** for " + minutes + " minute(s). Reason: " + reason);
        } else if (command === "untimeout") {
          if (!member.isCommunicationDisabled()) return i.editReply("That member is not currently timed out.");
          await member.timeout(null, reason + " • Moderator: " + i.user.tag);
          await i.editReply("💜 Removed timeout for **" + user.tag + "**.");
        } else {
          await member.kick(reason + " • Moderator: " + i.user.tag);
          await i.editReply("💜 Kicked **" + user.tag + "**. Reason: " + reason);
        }
      }
      await alert(i.guild, "Moderation action: " + command, "Moderator: " + i.user.tag + "\nTarget: " + user.tag + " (" + user.id + ")\nReason: " + reason, 0x168DFF);
    } catch (error) {
      console.error("Security moderation command failed:", error);
      await i.editReply("The action failed. Check my permissions, role position and the target member's role.");
    }
    return;
  }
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
  const cookieName = "cw_staff_session";
  const stateCookie = "cw_oauth_state";
  const attempts = new Map();
  const baseUrl = (process.env.DASHBOARD_BASE_URL || "").replace(/\/+$/, "");
  const staffRoles = new Set((process.env.STAFF_ROLE_IDS || "").split(",").map(x => x.trim()).filter(Boolean));

  function sign(value) { return crypto.createHmac("sha256", sessionSecret).update(value).digest("hex"); }
  function makeSession(userId) {
    const payload = [String(Date.now() + 8 * 60 * 60 * 1000), userId, crypto.randomBytes(18).toString("hex")].join(".");
    return payload + "." + sign(payload);
  }
  function readSignedCookie(req, name) {
    const raw = (req.headers.cookie || "").split(";").map(x => x.trim()).find(x => x.startsWith(name + "="))?.slice(name.length + 1);
    if (!raw || !sessionSecret) return null;
    const parts = raw.split("."), payload = parts.slice(0, -1).join("."), actual = parts[parts.length - 1];
    if (parts.length < 2 || actual.length !== sign(payload).length) return null;
    if (!crypto.timingSafeEqual(Buffer.from(actual), Buffer.from(sign(payload)))) return null;
    return parts;
  }
  function validSession(req) {
    const parts = readSignedCookie(req, cookieName);
    return Boolean(parts && /^\d+$/.test(parts[0]) && Number(parts[0]) > Date.now() && parts[1]);
  }
  function sameOrigin(req, res, next) {
    const origin = req.get("origin");
    if (!origin) return res.status(403).json({error:"Origin required."});
    if (origin) {
      try { if (new URL(origin).host !== req.get("host")) return res.status(403).json({ error: "Cross-origin request blocked." }); }
      catch { return res.status(403).json({ error: "Invalid request origin." }); }
    }
    next();
  }
  async function auth(req,res,next){
 if(!validSession(req))return res.status(401).json({error:"Staff Discord sign-in required."});
 const guild=client.guilds.cache.get(process.env.GUILD_ID);
 if(!client.isReady()||!guild)return res.status(503).json({error:"Discord bot is offline."});
 const id=readSignedCookie(req,cookieName)[1],member=await guild.members.fetch({user:id,force:true}).catch(()=>null);
 if(!member||!(trusted.has(id)||member.permissions.has(PermissionFlagsBits.Administrator)||member.roles.cache.some(r=>staffRoles.has(r.id))))return res.status(403).json({error:"Staff access no longer authorised."});
 req.cwAdmin=trusted.has(id)||member.permissions.has(PermissionFlagsBits.Administrator);next();
 }
  function setCookie(res, name, value, options = {}) {
    res.cookie(name, value, { httpOnly: true, secure: true, sameSite: "lax", maxAge: options.maxAge || 10 * 60 * 1000, path: "/" });
  }
  async function discordRequest(url, options = {}) {
    const response = await fetch(url, options);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.message || "Discord authentication failed.");
    return data;
  }
  app.get("/healthz", (_req, res) => res.status(200).send(client.isReady()?"CW Security online":"Dashboard running; Discord offline"));
  app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "dashboard.html")));
  app.get("/api/auth/discord", (req, res) => {
    if (!process.env.CLIENT_ID || !process.env.DISCORD_CLIENT_SECRET || !baseUrl || sessionSecret.length < 32) return res.status(503).send("Dashboard Discord login is not configured. Add DISCORD_CLIENT_SECRET, DASHBOARD_BASE_URL and DASHBOARD_SESSION_SECRET in Render.");
    const ip = req.ip || "unknown", now = Date.now(), recent = (attempts.get(ip) || []).filter(t => now - t < 10 * 60 * 1000);
    if (recent.length >= 20) return res.status(429).send("Too many sign-in attempts. Try again later.");
    recent.push(now); attempts.set(ip, recent);
    const state = crypto.randomBytes(24).toString("hex");
    setCookie(res, stateCookie, state + "." + sign(state), { maxAge: 10 * 60 * 1000 });
    const params = new URLSearchParams({ client_id: process.env.CLIENT_ID, redirect_uri: baseUrl + "/auth/discord/callback", response_type: "code", scope: "identify guilds guilds.members.read", state, prompt: "consent" });
    res.redirect("https://discord.com/oauth2/authorize?" + params.toString());
  });
  app.get("/auth/discord/callback", async (req, res) => {
    try {
      if (!req.query.code || !req.query.state) return res.redirect("/?auth=cancelled");
      const stateParts = readSignedCookie(req, stateCookie);
      const state = stateParts?.[0];
      if (!state || state !== req.query.state) return res.status(403).send("Invalid sign-in state. Please return to the dashboard and try again.");
      res.clearCookie(stateCookie, { httpOnly: true, secure: true, sameSite: "lax", path: "/" });
      const tokenBody = new URLSearchParams({ client_id: process.env.CLIENT_ID, client_secret: process.env.DISCORD_CLIENT_SECRET, grant_type: "authorization_code", code: String(req.query.code), redirect_uri: baseUrl + "/auth/discord/callback" });
      const token = await discordRequest("https://discord.com/api/oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: tokenBody });
      const headers = { Authorization: "Bearer " + token.access_token };
      const [user, guilds, member] = await Promise.all([
        discordRequest("https://discord.com/api/users/@me", { headers }),
        discordRequest("https://discord.com/api/users/@me/guilds", { headers }),
        discordRequest("https://discord.com/api/users/@me/guilds/" + process.env.GUILD_ID + "/member", { headers })
      ]);
      const guild = guilds.find(g => g.id === process.env.GUILD_ID);
      const isAdmin = Boolean(guild && (BigInt(guild.permissions || "0") & 8n) === 8n);
      const isTrusted = trusted.has(user.id);
      const hasStaffRole = Array.isArray(member.roles) && member.roles.some(roleId => staffRoles.has(roleId));
      if (!guild || !(isAdmin || isTrusted || hasStaffRole)) {
        console.warn("[CW DASHBOARD] Access denied for Discord user " + user.id);
        return res.status(403).send("Access denied. This dashboard is only for ClutchWare administrators and approved staff. Ask the server owner to add your Discord user ID to OWNER_IDS or your staff role ID to STAFF_ROLE_IDS.");
      }
      res.cookie(cookieName, makeSession(user.id), { httpOnly: true, secure: true, sameSite: "strict", maxAge: 8 * 60 * 60 * 1000, path: "/" });
      console.log("[CW DASHBOARD] Staff login: " + user.username + " (" + user.id + ")");
      res.redirect("/");
    } catch (error) {
      console.error("Discord dashboard login failed:", error);
      res.status(500).send("Discord sign-in could not be completed. Check the Render logs and OAuth configuration.");
    }
  });
  app.post("/api/logout", sameOrigin, auth, (_req, res) => {
    res.clearCookie(cookieName, { httpOnly: true, secure: true, sameSite: "strict", path: "/" });
    res.json({ ok: true });
  });
  app.get("/api/me", auth, (req, res) => {
    const parts = readSignedCookie(req, cookieName);
    res.json({ ok: true, userId: parts?.[1] || null });
  });
  app.get("/api/status", auth, async (_req, res) => {
    const guild = client.guilds.cache.get(process.env.GUILD_ID) || await client.guilds.fetch(process.env.GUILD_ID).catch(() => null);
    res.json({ online: client.isReady(), settings:securitySettings, canManage:_req.cwAdmin, lockedChannels:locked.size, uptime:Math.floor(process.uptime()), alertsCount: alerts, lastAlert, guild: guild ? { id: guild.id, name: guild.name, memberCount: guild.memberCount } : null });
  });
  app.get("/api/alerts", auth, (_req, res) => res.json({ alerts: alertHistory }));
  app.post("/api/settings",sameOrigin,auth,async(req,res)=>{
 if(!req.cwAdmin)return res.status(403).json({error:"Administrator required."});
 const {key,enabled}=req.body||{};if(!Object.hasOwn(securitySettings,key)||typeof enabled!=="boolean")return res.status(400).json({error:"Invalid setting."});
 const previous=securitySettings[key];securitySettings[key]=enabled;
 try{saveSecuritySettings()}catch{securitySettings[key]=previous;return res.status(500).json({error:"Could not save setting."})}
 await alert(client.guilds.cache.get(process.env.GUILD_ID),"Protection setting changed",key+" = "+enabled+" by "+readSignedCookie(req,cookieName)[1],0x168DFF);res.json({ok:true});
 });
 app.post("/api/lockdown", sameOrigin, auth, async (req, res) => {
 if(!req.cwAdmin)return res.status(403).json({error:"Administrator required."});
    const action = req.body?.action;
    if (![ "lock", "unlock" ].includes(action)) return res.status(400).json({ error: "Choose lock or unlock." });
    const parts = readSignedCookie(req, cookieName);
    const userId = parts?.[1];
    const guild = client.guilds.cache.get(process.env.GUILD_ID);
    if (!guild || !client.isReady()) return res.status(503).json({ error: "Discord bot is not connected." });
    if (!userId) return res.status(401).json({ error: "Please sign in again." });
    const member = await guild.members.fetch(userId).catch(() => null);
    const isAdmin = Boolean(member?.permissions.has(PermissionFlagsBits.Administrator));
    const isOwner = trusted.has(userId);
    const hasApprovedStaffRole = Boolean(member?.roles.cache.some(role => staffRoles.has(role.id)));
    if (!member || !(isAdmin || isOwner || hasApprovedStaffRole)) {
      return res.status(403).json({ error: "Administrator or approved ClutchWare staff access required." });
    }
    try {
      const changed = await setGuildLockdown(guild, action);
      await alert(guild, "Dashboard lockdown " + action, "Triggered from the CW Security Dashboard by Discord user " + userId + ". Updated " + changed + " text channels.", 0xF59E0B);
      res.json({ ok: true, message: (action === "lock" ? "Lockdown enabled. " : "Lockdown lifted. ") + changed + " channels updated." });
    } catch (error) { console.error("Dashboard lockdown failed:", error); res.status(500).json({ error: "Could not complete lockdown. Check bot permissions." }); }
  });
  const port = Number(process.env.PORT || 3000);
  app.listen(port, "0.0.0.0", () => console.log("CW Security Dashboard listening on port " + port));
}
client.once("clientReady", async () => {
  console.log("CW SECURITY BOT ONLINE as " + client.user.tag);
  const rest = new REST({ version: "10" }).setToken(process.env.BOT_TOKEN);
  try { await rest.put(Routes.applicationGuildCommands(process.env.CLIENT_ID, process.env.GUILD_ID), { body: commands }); console.log("CW Security slash commands registered."); }
  catch (e) { console.error("Command registration failed:", e); }
  client.user.setActivity("ClutchWare Security");
});
client.on("error", e => console.error("Discord client error:", e));
process.on("unhandledRejection", e => console.error("Unhandled rejection:", e));
startDashboard();
client.login(process.env.BOT_TOKEN).catch(e=>{console.error("Discord login failed:",e.message);process.exit(1)});
