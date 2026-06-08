// ============================================================
// Wisteria Security Bot
// Created by: Ayl
// Support Server: https://discord.gg/aerox
// © AeroX Development — All rights reserved
// ============================================================

import {
  Client,
  GatewayIntentBits,
  REST,
  Routes,
  SlashCommandBuilder,
  type ChatInputCommandInteraction,
  type StringSelectMenuInteraction,
  type ButtonInteraction,
  Events,
  ActivityType,
  PermissionFlagsBits,
  ContainerBuilder,
  TextDisplayBuilder,
  SeparatorBuilder,
  SectionBuilder,
  MediaGalleryBuilder,
  MediaGalleryItemBuilder,
  ThumbnailBuilder,
  MessageFlags,
  Message,
  type GuildMember,
  type TextChannel,
  type Collection,
  SeparatorSpacingSize,
  ButtonBuilder,
  ButtonStyle,
  ActionRowBuilder,
  StringSelectMenuBuilder,
  StringSelectMenuOptionBuilder,
  AutoModerationRuleEventType,
  AutoModerationRuleTriggerType,
  AutoModerationActionType,
  AuditLogEvent,
  Partials,
} from "discord.js";
import ms from "ms";

// Discord ExplicitContentFilter levels (not exported from discord.js directly)
// 0 = Disabled, 1 = MembersWithoutRoles, 2 = AllMembers
const EXPLICIT_CONTENT_FILTER_DISABLED = 0 as const;

const TOKEN = process.env["DISCORD_BOT_TOKEN"];
const APPLICATION_ID = process.env["DISCORD_APPLICATION_ID"];
const DEV_DOMAIN = process.env["REPLIT_DEV_DOMAIN"] ?? "";

if (!TOKEN) throw new Error("DISCORD_BOT_TOKEN is not set");
if (!APPLICATION_ID) throw new Error("DISCORD_APPLICATION_ID is not set");

const DEFAULT_PREFIX = "$";
const SUPPORT_URL = "https://discord.gg/aerox";
const INVITE_URL =
  "https://discord.com/oauth2/authorize?client_id=1480801631019995347&permissions=8&integration_type=0&scope=bot";
const BANNER_URL = "https://cdn.discordapp.com/attachments/1377577985460142092/1481602787833024572/0001_0.png?ex=69b5e3df&is=69b4925f&hm=384262aea630027c40639f3e5c7e51ab81626555ca5e90abe3cc222266c73ad4&";

const BAD_WORDS: string[] = [];

const NSFW_KEYWORDS: string[] = [
  "pussy", "vagina", "boobs", "boob", "tits", "tit", "titties",
  "naked", "nude", "nudes", "nudity",
  "dick", "cock", "penis", "balls", "ballsack",
  "porn", "pornography", "pornographic",
  "sex", "sexy", "sexting", "blowjob", "handjob",
  "masturbate", "masturbation", "orgasm", "cumshot", "cum",
  "hentai", "nsfw", "erotic", "erotica",
  "explicit", "onlyfans", "xxx",
];
const guildCustomBadWords = new Map<string, string[]>();

const WL_TYPES = ["spam", "ping", "advertising", "quarantine", "everyone", "vanity", "antinuke", "nsfw", "rolegive"] as const;
type WLType = typeof WL_TYPES[number];
const WL_LABELS: Record<WLType, string> = {
  spam: "Spam Whitelist",
  ping: "Ping Whitelist",
  advertising: "Advertising Whitelist",
  quarantine: "Quarantine Whitelist",
  everyone: "@everyone Ping Whitelist",
  vanity: "Vanity Whitelist",
  antinuke: "Anti-Nuke Whitelist",
  nsfw: "NSFW Whitelist",
  rolegive: "Role Give Whitelist",
};
const WL_DESC: Record<WLType, string> = {
  spam: "Bypass spam & caps detection",
  ping: "Bypass mass mention detection",
  advertising: "Bypass invite & link filter",
  quarantine: "Bypass quarantine restrictions",
  everyone: "Bypass @everyone/@here block",
  vanity: "Allowed to edit vanity URL",
  antinuke: "Bypass anti-nuke detection",
  nsfw: "Bypass NSFW content scanning",
  rolegive: "Grant dangerous roles without quarantine",
};
const guildWhitelist = new Map<string, Map<string, Set<WLType>>>();
const guildVanityProtection = new Map<string, boolean>();

interface SnipedMessage {
  content: string;
  authorId: string;
  authorTag: string;
  authorAvatar: string;
  deletedAt: number;
  originalTimestamp: number;
  attachmentUrl?: string;
  attachmentName?: string;
}
const snipeCache = new Map<string, SnipedMessage[]>();
const SNIPE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const SNIPE_MAX = 50;

interface EditSnipedMessage {
  contentBefore: string;
  authorId: string;
  authorTag: string;
  authorAvatar: string;
  editedAt: number;
  originalTimestamp: number;
}
const editSnipeCache = new Map<string, EditSnipedMessage[]>();
const EDIT_SNIPE_MAX = 20;

const guildAntiNuke = new Map<string, boolean>();
const antiNukeTracking = new Map<string, number[]>();
const ANTI_NUKE_THRESHOLDS = {
  channelDelete: { count: 2, window: 10_000 },
  roleDelete:    { count: 2, window: 10_000 },
  ban:           { count: 2, window: 10_000 },
  kick:          { count: 3, window: 10_000 },
  webhookCreate: { count: 3, window: 10_000 },
  massMessage:   { count: 15, window: 5_000 },
} as const;
type AntiNukeAction = keyof typeof ANTI_NUKE_THRESHOLDS;

interface AfkData {
  reason: string;
  since: number;
}
const afkUsers = new Map<string, AfkData>();
const afkPingers = new Map<string, number>();

function formatAfkDuration(ms: number): string {
  const totalSecs = Math.floor(ms / 1000);
  const hrs = Math.floor(totalSecs / 3600);
  const mins = Math.floor((totalSecs % 3600) / 60);
  const secs = totalSecs % 60;
  const parts: string[] = [];
  if (hrs > 0) parts.push(`${hrs} hr`);
  if (mins > 0) parts.push(`${mins} min`);
  if (secs > 0 || parts.length === 0) parts.push(`${secs} sec`);
  return parts.join(", ");
}

function trackAntiNuke(guildId: string, userId: string, action: AntiNukeAction): number {
  const key = `${guildId}:${userId}:${action}`;
  const { window: windowMs } = ANTI_NUKE_THRESHOLDS[action];
  const now = Date.now();
  const timestamps = (antiNukeTracking.get(key) ?? []).filter(t => now - t < windowMs);
  timestamps.push(now);
  antiNukeTracking.set(key, timestamps);
  return timestamps.length;
}

async function applyAntiNukeAction(client: Client, guildId: string, userId: string, action: AntiNukeAction, count: number): Promise<void> {
  if (!guildAntiNuke.get(guildId)) return;
  const guild = await client.guilds.fetch(guildId).catch(() => null);
  if (!guild) return;
  if (userId === guild.ownerId) return;
  if (hasWL(guildId, userId, "antinuke")) return;
  const member = await guild.members.fetch(userId).catch(() => null);
  if (!member || !member.manageable) return;

  const roleId = guildQuarantineRoles.get(guildId);
  if (roleId) {
    const prevRoles = member.roles.cache.filter(r => r.id !== guild.id && r.id !== roleId).map(r => r.id);
    quarantinedUsers.set(`${userId}-${guildId}`, prevRoles);
    await member.roles.set([roleId], `[ANTI-NUKE] ${action} ×${count}`).catch(() => {});
    trackQuarantineSoftban(guildId, userId);
    softbanQuarantinedUser(guild, userId, `[ANTI-NUKE] ${action} ×${count}`).catch(() => {});
  } else {
    await member.timeout(30 * 60 * 1000, `[ANTI-NUKE] ${action} ×${count}`).catch(() => {});
  }
  await sendLog(client, guildId,
    `<:white_lock:1482624941915508759> **Anti-Nuke Alert** | <@${userId}> auto-quarantined & softbanned\n↳ **Action:** ${action} · **Count:** ${count} in rapid succession · Will be re-quarantined on rejoin`
  );
}

async function applyQuarantineChannelOverwrites(guild: import("discord.js").Guild, roleId: string): Promise<void> {
  for (const [, channel] of guild.channels.cache) {
    const ch = channel as import("discord.js").GuildChannel;
    if (!("permissionOverwrites" in ch)) continue;
    await ch.permissionOverwrites.edit(roleId, {
      SendMessages: false,
      SendMessagesInThreads: false,
      AddReactions: false,
      Speak: false,
      Stream: false,
      Connect: false,
      UseVAD: false,
      UseApplicationCommands: false,
      CreatePublicThreads: false,
      CreatePrivateThreads: false,
    }, { reason: "Wisteria: Quarantine role — deny all interaction" } as never).catch(() => {});
  }
}

async function softbanQuarantinedUser(guild: import("discord.js").Guild, userId: string, reason: string): Promise<void> {
  try {
    await guild.members.ban(userId, { deleteMessageSeconds: 86400, reason: `[QUARANTINE SOFTBAN] ${reason}` });
    await new Promise(r => setTimeout(r, 2000));
    await guild.members.unban(userId, "Quarantine softban — auto unban for rejoin re-quarantine");
  } catch { /* ignore — user may not be bannable */ }
}

function trackQuarantineSoftban(guildId: string, userId: string): void {
  if (!guildSoftbannedQuarantined.has(guildId)) guildSoftbannedQuarantined.set(guildId, new Set());
  guildSoftbannedQuarantined.get(guildId)!.add(userId);
}

function buildSnipeContainer(sniped: SnipedMessage, index: number, total: number, channelId: string): object[] {
  const deletedAt = Math.floor(sniped.deletedAt / 1000);
  const originalAt = Math.floor(sniped.originalTimestamp / 1000);
  const container = new ContainerBuilder().setAccentColor(0xf79cdd);

  container.addSectionComponents(
    new SectionBuilder()
      .addTextDisplayComponents(new TextDisplayBuilder().setContent(
        [`**${sniped.authorTag}** • \`${sniped.authorId}\``,
         `-# Deleted <t:${deletedAt}:R> · ${index + 1}/${total} · <t:${originalAt}:f>`].join("\n")
      ))
      .setThumbnailAccessory(new ThumbnailBuilder().setURL(sniped.authorAvatar).setDescription("avatar"))
  );

  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
  const contentText = sniped.content ? sniped.content.slice(0, 900) : "*(no text content)*";
  container.addTextDisplayComponents(new TextDisplayBuilder().setContent(`**Message Content:**\n${contentText}`));

  if (sniped.attachmentUrl) {
    container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(`**Attachment:** ${sniped.attachmentName ?? "file"}`));
    container.addMediaGalleryComponents(
      new MediaGalleryBuilder().addItems(
        new MediaGalleryItemBuilder().setURL(sniped.attachmentUrl).setDescription(sniped.attachmentName ?? "attachment")
      )
    );
  }

  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
  container.addActionRowComponents(
    new ActionRowBuilder<ButtonBuilder>().addComponents(
      new ButtonBuilder()
        .setCustomId(`snipe_nav:prev:${channelId}:${index}`)
        .setLabel("←")
        .setStyle(index <= 0 ? ButtonStyle.Secondary : ButtonStyle.Primary)
        .setDisabled(index <= 0),
      new ButtonBuilder()
        .setCustomId(`snipe_nav:del:${channelId}:${index}`)
        .setLabel("Delete")
        .setStyle(ButtonStyle.Danger),
      new ButtonBuilder()
        .setCustomId(`snipe_nav:fwd:${channelId}:${index}`)
        .setLabel("→")
        .setStyle(index >= total - 1 ? ButtonStyle.Secondary : ButtonStyle.Primary)
        .setDisabled(index >= total - 1),
    )
  );

  return [container.toJSON()];
}

const NSFW_SOFTBAN_LIMIT = 3;
const VIOLATION_LIMIT = 5;
const VIOLATION_TIMEOUT_MS = 5 * 60 * 1000;

type ViolationType = "link" | "badword" | "ping" | "spam" | "nsfw";
const userViolations = new Map<string, Map<ViolationType, number>>();
const nsfwViolations = new Map<string, number>();
const guildVanityCode = new Map<string, string>();
const INVITE_REGEX = /discord\.gg\/(?!aerox\b)[a-zA-Z0-9]+/i;
const LINK_REGEX = /https?:\/\/[^\s]+/i;
const ALLOWED_LINKS: string[] = ["discord.com", "tenor.com", "giphy.com", "discord.gg/aerox"];

const SPAM_LIMIT = 5;
const SPAM_WINDOW_MS = 5000;
const RAID_JOIN_LIMIT = 10;
const RAID_WINDOW_MS = 30000;
const NEW_ACCOUNT_DAYS = 7;
const MAX_MENTIONS = 5;
const CAPS_THRESHOLD = 0.7;
const CAPS_MIN_LENGTH = 10;
const MUTE_DURATIONS: Record<string, number> = {
  "1": 60000, "5": 300000, "10": 600000, "30": 1800000, "60": 3600000,
};

const guildPrefixes = new Map<string, string>();
const userMessageTimestamps = new Map<string, number[]>();
const userWarnings = new Map<string, number>();
const guildLogChannels = new Map<string, string>();
const guildRaidMode = new Map<string, boolean>();
const recentJoinTimestamps: number[] = [];
const mutedUsers = new Set<string>();
const guildQuarantineRoles = new Map<string, string>();
const quarantinedUsers = new Map<string, string[]>();
const guildSoftbannedQuarantined = new Map<string, Set<string>>();
const interactiveOwners = new Map<string, string>();
let setPrefixCommandId = "";

function getPrefix(guildId?: string | null): string {
  if (!guildId) return DEFAULT_PREFIX;
  return guildPrefixes.get(guildId) ?? DEFAULT_PREFIX;
}

async function resolveGuildMember(guild: import("discord.js").Guild, arg: string): Promise<GuildMember | null> {
  if (!arg) return null;
  const id = arg.match(/^<@!?(\d{17,20})>$/)?.[1] ?? (arg.match(/^\d{17,20}$/) ? arg : null);
  if (id) return guild.members.fetch(id).catch(() => null);
  return guild.members.cache.find(m =>
    m.user.username.toLowerCase() === arg.toLowerCase() ||
    m.displayName.toLowerCase() === arg.toLowerCase()
  ) ?? null;
}

async function resolveUserAndMember(client: Client, guild: import("discord.js").Guild, arg: string): Promise<{ user: import("discord.js").User | null; member: GuildMember | null }> {
  if (!arg) return { user: null, member: null };
  const id = arg.match(/^<@!?(\d{17,20})>$/)?.[1] ?? (arg.match(/^\d{17,20}$/) ? arg : null);
  if (id) {
    const member = await guild.members.fetch(id).catch(() => null);
    const user = member?.user ?? await client.users.fetch(id).catch(() => null);
    return { user: user ?? null, member };
  }
  const member = guild.members.cache.find(m =>
    m.user.username.toLowerCase() === arg.toLowerCase() ||
    m.displayName.toLowerCase() === arg.toLowerCase()
  ) ?? null;
  return { user: member?.user ?? null, member };
}

function resolveRole(guild: import("discord.js").Guild, arg: string): import("discord.js").Role | null {
  if (!arg) return null;
  const id = arg.match(/^<@&(\d{17,20})>$/)?.[1] ?? (arg.match(/^\d{17,20}$/) ? arg : null);
  if (id) return guild.roles.cache.get(id) ?? null;
  return guild.roles.cache.find(r => r.name.toLowerCase() === arg.toLowerCase()) ?? null;
}

function hasWL(guildId: string, userId: string, type: WLType): boolean {
  return guildWhitelist.get(guildId)?.get(userId)?.has(type) ?? false;
}

function getUserWLTypes(guildId: string, userId: string): Set<WLType> {
  return guildWhitelist.get(guildId)?.get(userId) ?? new Set<WLType>();
}

function wlBitfield(types: Set<WLType>): number {
  return WL_TYPES.reduce((bits, t, i) => (types.has(t) ? bits | (1 << i) : bits), 0);
}

function wlFromBitfield(bits: number): Set<WLType> {
  return new Set(WL_TYPES.filter((_, i) => !!(bits & (1 << i))));
}

function buildWhitelistInteractive(targetId: string, targetTag: string, currentTypes: Set<WLType>): object[] {
  const container = new ContainerBuilder().setAccentColor(0xf79cdd);
  container.addTextDisplayComponents(
    new TextDisplayBuilder().setContent(
      `## <:Whitelist:1482625770068119735> Interactive Whitelist\n**User:** ${targetTag}\n-# Select categories from the dropdown — changes save automatically.`
    )
  );
  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));

  const allActive = WL_TYPES.every(t => currentTypes.has(t));
  container.addActionRowComponents(
    new ActionRowBuilder<StringSelectMenuBuilder>().addComponents(
      new StringSelectMenuBuilder()
        .setCustomId(`wl_menu:${targetId}`)
        .setPlaceholder("Select whitelist categories...")
        .setMinValues(0)
        .setMaxValues(WL_TYPES.length + 1)
        .addOptions(
          new StringSelectMenuOptionBuilder()
            .setLabel("✦ Whitelist All")
            .setDescription("Grant all whitelist permissions — user can bypass everything")
            .setValue("all")
            .setDefault(allActive),
          ...WL_TYPES.map(t =>
            new StringSelectMenuOptionBuilder()
              .setLabel(WL_LABELS[t])
              .setDescription(WL_DESC[t])
              .setValue(t)
              .setDefault(currentTypes.has(t))
          )
        )
    )
  );

  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
  const activeList = allActive ? "All permissions" : ([...currentTypes].map(t => WL_LABELS[t]).join(", ") || "None");
  container.addTextDisplayComponents(
    new TextDisplayBuilder().setContent(`-# Currently active: **${activeList}**`)
  );
  container.addActionRowComponents(
    new ActionRowBuilder<ButtonBuilder>().addComponents(
      new ButtonBuilder().setCustomId(`wl_save:${targetId}`).setLabel("Save").setStyle(ButtonStyle.Success),
      new ButtonBuilder().setCustomId("wl_c").setLabel("Cancel").setStyle(ButtonStyle.Danger)
    )
  );
  return [container.toJSON()];
}

async function handleButtonInteraction(interaction: ButtonInteraction): Promise<void> {
  if (!interaction.guildId) return;
  const [action, ...parts] = interaction.customId.split(":");
  const guildId = interaction.guildId;
  const prefix = getPrefix(guildId);

  const ownerId = interactiveOwners.get(interaction.message.id);
  if (ownerId && ownerId !== interaction.user.id) {
    await interaction.reply({ content: `This isn't your Help menu, use \`${prefix}help\` to get started.`, ephemeral: true });
    return;
  }

  if (action === "wl_save") {
    const targetId = parts[0];
    const guildId = interaction.guildId;
    const types = guildWhitelist.get(guildId)?.get(targetId) ?? new Set<WLType>();
    const allActive = WL_TYPES.every(t => types.has(t));
    const activeList = allActive ? "All permissions" : ([...types].map(t => WL_LABELS[t]).join(", ") || "None");
    const targetTag = await interaction.client.users.fetch(targetId).then(u => u.tag).catch(() => targetId);
    const container = new ContainerBuilder().setAccentColor(0x57f287);
    container.addTextDisplayComponents(
      new TextDisplayBuilder().setContent(
        `## <:Whitelist:1482625770068119735> Whitelist Saved\n**User:** ${targetTag}\n-# Active permissions: **${activeList}**`
      )
    );
    await interaction.update({ components: [container.toJSON()], flags: MessageFlags.IsComponentsV2 });
    return;
  }

  if (action === "wl_c") {
    await interaction.update({
      components: [buildInfoContainer("Whitelist", ["Cancelled. No changes were made."]).toJSON()],
      flags: MessageFlags.IsComponentsV2,
    });

  } else if (action === "cat_nav") {
    const [dir, currentCat] = parts;
    const avatarUrl = interaction.client.user?.displayAvatarURL({ extension: "png", size: 512 }) ?? "";
    const idx = CATEGORY_ORDER.indexOf(currentCat as CategoryKey);

    if (dir === "home") {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      await interaction.update({ components: buildHelpMenu(prefix, avatarUrl) as any, flags: MessageFlags.IsComponentsV2 });
    } else if (dir === "back" && idx > 0) {
      const prevCat = CATEGORY_ORDER[idx - 1];
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      await interaction.update({ components: buildCategoryHelp(prevCat, prefix, avatarUrl) as any, flags: MessageFlags.IsComponentsV2 });
    } else if (dir === "fwd" && idx < CATEGORY_ORDER.length - 1) {
      const nextCat = CATEGORY_ORDER[idx + 1];
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      await interaction.update({ components: buildCategoryHelp(nextCat, prefix, avatarUrl) as any, flags: MessageFlags.IsComponentsV2 });
    } else {
      await interaction.deferUpdate();
    }

  } else if (action === "snipe_nav") {
    const [dir, channelId, indexStr] = parts;
    const list = snipeCache.get(channelId);
    if (!list || list.length === 0) {
      await interaction.reply({ content: "No sniped messages in this channel anymore.", ephemeral: true });
      return;
    }
    let newIndex = parseInt(indexStr);
    if (dir === "prev") newIndex = Math.max(0, newIndex - 1);
    else if (dir === "fwd") newIndex = Math.min(list.length - 1, newIndex + 1);
    else if (dir === "del") {
      list.splice(newIndex, 1);
      if (list.length === 0) {
        snipeCache.delete(channelId);
        await interaction.update({
          components: [buildInfoContainer("Snipe", ["Snipe deleted. No more sniped messages in this channel."]).toJSON()],
          flags: MessageFlags.IsComponentsV2,
        });
        return;
      }
      newIndex = Math.min(newIndex, list.length - 1);
    }
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await interaction.update({ components: buildSnipeContainer(list[newIndex], newIndex, list.length, channelId) as any, flags: MessageFlags.IsComponentsV2 });
  }
}

function buildContainer(title: string, lines: string[], accentColor?: number, footer?: string): ContainerBuilder {
  const c = new ContainerBuilder();
  if (accentColor !== undefined) c.setAccentColor(accentColor);
  c.addTextDisplayComponents(new TextDisplayBuilder().setContent(`## ${title}`));
  c.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
  c.addTextDisplayComponents(new TextDisplayBuilder().setContent(lines.join("\n")));
  if (footer) {
    c.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    c.addTextDisplayComponents(new TextDisplayBuilder().setContent(`-# ${footer}`));
  }
  return c;
}

const buildSuccessContainer = (t: string, l: string[], f?: string) => buildContainer(t, l, 0x00ff88, f);
const buildErrorContainer = (t: string, l: string[], f?: string) => buildContainer(t, l, 0xff4444, f);
const buildWarnContainer = (t: string, l: string[], f?: string) => buildContainer(t, l, 0xffaa00, f);
const buildInfoContainer = (t: string, l: string[], f?: string) => buildContainer(t, l, 0xf79cdd, f);

const CATEGORY_ORDER = ["moderation", "security", "antinuke", "whitelist", "vanity", "nsfw", "general"] as const;
type CategoryKey = typeof CATEGORY_ORDER[number];
const CATEGORY_META: Record<string, { emoji: string; name: string; desc: string }> = {
  moderation: { emoji: "<:Staff:1482624915470553219>", name: "Moderation", desc: "Commands for warning, muting, kicking, banning & message controls." },
  security:   { emoji: "<:white_lock:1482624941915508759>", name: "Security", desc: "Commands for anti-raid, word filter, auto-mod & server lockdown." },
  antinuke:   { emoji: "<:white_lock:1482624941915508759>", name: "Anti-Nuke", desc: "Commands to enable auto-quarantine for destructive server actions." },
  whitelist:  { emoji: "<:Whitelist:1482625770068119735>", name: "Whitelist", desc: "Commands to grant trusted users exemptions from protection systems." },
  vanity:     { emoji: "<:link:1482646144742854777>", name: "Vanity Protection", desc: "Commands to guard your server's custom invite URL." },
  nsfw:       { emoji: "<:white_dustbin:1482626410269905069>", name: "NSFW Protection", desc: "Automatically detects and removes explicit content. Runs passively with no commands." },
  general:    { emoji: "<:general:1482638327243866253>", name: "General", desc: "Commands for help, ping, prefix, server info & user utilities." },
};

const CATEGORY_COMMANDS: Record<string, string[]> = {
  moderation: ["warn", "mute", "unmute", "kick", "ban", "softban", "tempban", "unban", "block", "unblock", "slowmode", "purge", "rolegive", "roleremove", "temprole", "setquarantine", "quarantine", "unquarantine"],
  security:   ["lockdown", "unlock", "raid", "setlog", "unblind", "setupautomod", "filter add", "filter remove", "filter list"],
  antinuke:   ["antinuke enable", "antinuke disable", "antinuke"],
  whitelist:  ["wl", "whitelist list"],
  vanity:     ["vp enable", "vp disable"],
  nsfw:       [],
  general:    ["help", "ping", "info", "setprefix", "afk", "serverinfo", "servericon", "avatar", "banner", "status", "snipe", "editsnipe"],
};

const CATEGORY_NAME_MAP: Record<string, string> = {
  moderation: "moderation",
  mod: "moderation",
  security: "security",
  sec: "security",
  antinuke: "antinuke",
  "anti-nuke": "antinuke",
  an: "antinuke",
  whitelist: "whitelist",
  wl: "whitelist",
  vanity: "vanity",
  "vanity protection": "vanity",
  vp: "vanity",
  nsfw: "nsfw",
  "nsfw protection": "nsfw",
  general: "general",
  gen: "general",
};

function buildNavButtons(category: string): ActionRowBuilder<ButtonBuilder> {
  const idx = CATEGORY_ORDER.indexOf(category as CategoryKey);
  const isFirst = idx <= 0;
  const isLast = idx >= CATEGORY_ORDER.length - 1;
  return new ActionRowBuilder<ButtonBuilder>().addComponents(
    new ButtonBuilder()
      .setCustomId(`cat_nav:back:${category}`)
      .setLabel("Back")
      .setEmoji({ id: "1482624887683027047", name: "white_arrow_left" })
      .setStyle(isFirst ? ButtonStyle.Secondary : ButtonStyle.Primary)
      .setDisabled(isFirst),
    new ButtonBuilder()
      .setCustomId(`cat_nav:home:${category}`)
      .setLabel("Home")
      .setStyle(ButtonStyle.Secondary),
    new ButtonBuilder()
      .setCustomId(`cat_nav:fwd:${category}`)
      .setLabel("Forward")
      .setEmoji({ name: "White_Arrow", id: "1482664508127182870" })
      .setStyle(isLast ? ButtonStyle.Secondary : ButtonStyle.Primary)
      .setDisabled(isLast),
  );
}

function buildCategorySelectMenu(selected?: string): ActionRowBuilder<StringSelectMenuBuilder> {
  return new ActionRowBuilder<StringSelectMenuBuilder>().addComponents(
    new StringSelectMenuBuilder()
      .setCustomId("help_category")
      .setPlaceholder("Browse a category...")
      .addOptions(
        new StringSelectMenuOptionBuilder()
          .setLabel("Moderation")
          .setDescription("Purge, warn, mute, kick, ban, unban")
          .setValue("moderation")
          .setEmoji("<:Staff:1482624915470553219>")
          .setDefault(selected === "moderation"),
        new StringSelectMenuOptionBuilder()
          .setLabel("Security")
          .setDescription("Lockdown, raid mode, auto-mod settings")
          .setValue("security")
          .setEmoji("<:white_lock:1482624941915508759>")
          .setDefault(selected === "security"),
        new StringSelectMenuOptionBuilder()
          .setLabel("Whitelist")
          .setDescription("Manage trusted users who bypass auto-mod")
          .setValue("whitelist")
          .setEmoji("<:Whitelist:1482625770068119735>")
          .setDefault(selected === "whitelist"),
        new StringSelectMenuOptionBuilder()
          .setLabel("Vanity Protection")
          .setDescription("Protect your server's custom invite link")
          .setValue("vanity")
          .setEmoji({ id: "1482646144742854777", name: "link" })
          .setDefault(selected === "vanity"),
        new StringSelectMenuOptionBuilder()
          .setLabel("Anti-Nuke")
          .setDescription("Auto-quarantine destructive users")
          .setValue("antinuke")
          .setEmoji({ id: "1482624941915508759", name: "white_lock" })
          .setDefault(selected === "antinuke"),
        new StringSelectMenuOptionBuilder()
          .setLabel("NSFW Protection")
          .setDescription("Detect and remove explicit/pornographic content")
          .setValue("nsfw")
          .setEmoji({ name: "white_dustbin", id: "1482626410269905069" })
          .setDefault(selected === "nsfw"),
        new StringSelectMenuOptionBuilder()
          .setLabel("General")
          .setDescription("Help, ping, info, set prefix & utilities")
          .setValue("general")
          .setEmoji({ id: "1482638327243866253", name: "general" })
          .setDefault(selected === "general"),
        new StringSelectMenuOptionBuilder()
          .setLabel("Back")
          .setDescription("Return to the main help menu")
          .setValue("back")
          .setEmoji({ id: "1482624887683027047", name: "white_arrow_left" })
      )
  );
}

function buildHelpMenu(prefix: string, avatarUrl: string): object[] {
  const container = new ContainerBuilder().setAccentColor(0xf79cdd);

  container.addMediaGalleryComponents(
    new MediaGalleryBuilder().addItems(
      new MediaGalleryItemBuilder().setURL(BANNER_URL).setDescription("Security Bot Banner")
    )
  );

  container.addActionRowComponents(
    new ActionRowBuilder<ButtonBuilder>().addComponents(
      new ButtonBuilder().setLabel("Invite").setStyle(ButtonStyle.Link).setURL(INVITE_URL),
      new ButtonBuilder().setLabel("Website").setStyle(ButtonStyle.Link).setURL("https://inamusic.in/"),
      new ButtonBuilder().setLabel("Support").setStyle(ButtonStyle.Link).setURL(SUPPORT_URL)
    )
  );

  container.addTextDisplayComponents(new TextDisplayBuilder().setContent("## Help Menu"));
  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));

  const setPrefixMention = setPrefixCommandId ? `</setprefix:${setPrefixCommandId}>` : `/setprefix`;
  container.addSectionComponents(
    new SectionBuilder()
      .addTextDisplayComponents(
        new TextDisplayBuilder().setContent(
          [
            `**›** **Prefix for this server:** \`${prefix}\``,
            `**›** **Set prefix with:** ${setPrefixMention}`,
            `**›** **Join Support Server For Help**`,
          ].join("\n")
        )
      )
      .setThumbnailAccessory(new ThumbnailBuilder().setURL(avatarUrl).setDescription("Bot avatar"))
  );

  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
  container.addTextDisplayComponents(new TextDisplayBuilder().setContent("**Select a category below to browse commands:**"));
  container.addActionRowComponents(buildCategorySelectMenu());

  return [container.toJSON()];
}

function buildCategoryHelp(category: string, prefix: string, avatarUrl: string): object[] {
  const container = new ContainerBuilder().setAccentColor(0xf79cdd);
  const meta = CATEGORY_META[category] ?? { emoji: "", name: category, desc: "" };
  const commands = CATEGORY_COMMANDS[category] ?? [];

  container.addTextDisplayComponents(
    new TextDisplayBuilder().setContent(`## ${meta.emoji}  ${meta.name}`)
  );
  container.addTextDisplayComponents(
    new TextDisplayBuilder().setContent(meta.desc)
  );

  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));

  if (commands.length > 0) {
    container.addTextDisplayComponents(
      new TextDisplayBuilder().setContent(`**Available Commands [${commands.length}]**`)
    );
    const commandList = commands.map(cmd => `\`${prefix}${cmd}\``).join(", ");
    container.addTextDisplayComponents(
      new TextDisplayBuilder().setContent(commandList)
    );
  } else {
    container.addTextDisplayComponents(
      new TextDisplayBuilder().setContent(`*This module runs automatically — no commands needed.*`)
    );
  }

  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
  container.addTextDisplayComponents(
    new TextDisplayBuilder().setContent(`Use \`${prefix}help <category>\` for detailed information about a category.`)
  );
  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
  container.addActionRowComponents(buildCategorySelectMenu(category));
  container.addActionRowComponents(buildNavButtons(category));

  return [container.toJSON()];
}

function buildCategoryInfoPanel(category: string, prefix: string): object[] {
  const container = new ContainerBuilder().setAccentColor(0xf79cdd);
  const meta = CATEGORY_META[category] ?? { emoji: "", name: category, desc: "" };
  const commands = CATEGORY_COMMANDS[category] ?? [];

  container.addTextDisplayComponents(
    new TextDisplayBuilder().setContent(`## ${meta.emoji}  ${meta.name}`)
  );
  container.addTextDisplayComponents(
    new TextDisplayBuilder().setContent(meta.desc)
  );
  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));

  if (category === "moderation") {
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**Usage**`,
        `\`${prefix}warn @user [reason]\` — Issue a warning to a member`,
        `\`${prefix}mute @user <dur> [reason]\` — Timeout a member (e.g. \`1h\`, \`30m\`)`,
        `\`${prefix}unmute @user\` — Remove a timeout`,
        `\`${prefix}kick @user [reason]\` — Kick a member`,
        `\`${prefix}ban @user [reason]\` — Permanently ban a member`,
        `\`${prefix}softban @user [reason]\` — Ban then immediately unban to purge messages`,
        `\`${prefix}tempban @user <dur> [reason]\` — Temporarily ban a member`,
        `\`${prefix}unban <userId>\` — Unban a member by ID`,
        `\`${prefix}block @user [reason]\` — Block a member from the current channel`,
        `\`${prefix}unblock @user\` — Unblock a member`,
        `\`${prefix}slowmode [#channel] <seconds>\` — Set channel slowmode`,
        `\`${prefix}purge <1–1000>\` — Bulk delete messages`,
        `\`${prefix}rolegive @user @role\` — Assign a role (alias: \`ar\`)`,
        `\`${prefix}roleremove @user @role\` — Remove a role (alias: \`rr\`)`,
        `\`${prefix}temprole @user @role <dur>\` — Assign a role temporarily`,
        `\`${prefix}setquarantine @role\` — Set the quarantine role`,
        `\`${prefix}quarantine @user [reason]\` — Restrict a member`,
        `\`${prefix}unquarantine @user\` — Lift a quarantine restriction`,
        ``,
        `-# Requires **Kick Members**, **Ban Members**, or **Manage Messages** permissions where applicable.`,
      ].join("\n")
    ));

  } else if (category === "security") {
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**Usage**`,
        `\`${prefix}lockdown [#channel] [reason]\` — Lock a channel (deny Send Messages)`,
        `\`${prefix}unlock [#channel]\` — Unlock a previously locked channel`,
        `\`${prefix}raid\` — Toggle anti-raid mode on/off`,
        `\`${prefix}setlog #channel\` — Set the channel to receive moderation logs`,
        `\`${prefix}unblind @user [#channel]\` — Restore a user's visibility in a channel`,
        `\`${prefix}setupautomod\` — Register Discord's built-in AutoMod rules`,
        `\`${prefix}filter add <word>\` — Add a word to the filter`,
        `\`${prefix}filter add w1, w2, w3\` — Add multiple words at once`,
        `\`${prefix}filter remove <word>\` — Remove a word from the filter`,
        `\`${prefix}filter remove all\` — Clear all filtered words`,
        `\`${prefix}filter list\` — View all currently filtered words`,
      ].join("\n")
    ));
    container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**Always-Active Protections**`,
        `**Anti-Spam** — 5 messages in 5s → 5 min timeout`,
        `**Anti-Raid** — 10+ joins in 30s → automatic lockdown`,
        `**Invite Filter** — Blocks unauthorized Discord invites`,
        `**Link Filter** — 5 violations → timeout`,
        `**Mass Mention** — 5+ pings → 5 violations → timeout`,
        `**Caps Filter** — 70%+ caps → message deleted`,
        `**@everyone Block** — Prevents unauthorized mass pings`,
        `**Dangerous Role** — Auto-quarantines unauthorized role givers`,
      ].join("\n")
    ));

  } else if (category === "antinuke") {
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**Usage**`,
        `\`${prefix}antinuke enable\` — Enable anti-nuke protection`,
        `\`${prefix}antinuke disable\` — Disable anti-nuke protection`,
        `\`${prefix}antinuke\` — View current anti-nuke status`,
        ``,
        `-# Alias: \`${prefix}an\` · Requires **Administrator** · A quarantine role must be set via \`${prefix}setquarantine\``,
      ].join("\n")
    ));
    container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**Protected Actions & Thresholds**`,
        `**Channel Delete** — 2+ deletions in 10 seconds`,
        `**Role Delete** — 2+ deletions in 10 seconds`,
        `**Mass Ban** — 2+ bans in 10 seconds`,
        `**Mass Kick** — 3+ kicks in 10 seconds`,
        `**Webhook Create** — 3+ creates in 10 seconds`,
        `**Dangerous Role Assignment** — Instant quarantine of giver & receiver`,
        ``,
        `-# The server owner is always exempt · Bot must have Manage Roles above the target role`,
      ].join("\n")
    ));

  } else if (category === "whitelist") {
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**Usage**`,
        `\`${prefix}wl @user\` — Open the whitelist panel for a user`,
        `\`${prefix}whitelist list\` — View all whitelisted users`,
        ``,
        `-# Toggle the desired bypass categories in the panel, then press **Save** · Requires **Administrator**`,
      ].join("\n")
    ));
    container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**Bypass Categories**`,
        `**✦ Whitelist All** — Bypass all protection systems`,
        `**Spam** — Bypass spam & caps detection`,
        `**Ping** — Bypass mass mention limits`,
        `**Advertising** — Bypass invite & link filter`,
        `**@everyone** — Bypass @everyone / @here block`,
        `**Vanity** — Permitted to edit the server vanity URL`,
        `**Anti-Nuke** — Bypass anti-nuke quarantine`,
        `**NSFW** — Bypass NSFW content scanning`,
        `**Role Give** — Grant dangerous roles without triggering protection`,
      ].join("\n")
    ));

  } else if (category === "vanity") {
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**Usage**`,
        `\`${prefix}vp enable\` — Enable vanity URL protection`,
        `\`${prefix}vp disable\` — Disable vanity URL protection`,
        ``,
        `**To allow a user to edit the vanity URL:**`,
        `Run \`${prefix}wl @user\` → toggle **Vanity Whitelist** → Save`,
        ``,
        `-# Requires a quarantine role, **Manage Guild** permission, and a server Vanity URL (Level 3 boosting)`,
      ].join("\n")
    ));

  } else if (category === "nsfw") {
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**How it works**`,
        `Automatically detects and removes explicit images, videos, and text using Discord's content scanning API. No setup required — it is always active once the bot is in your server.`,
        ``,
        `**Strike System**`,
        `**Strike 1 / 3** — Message deleted, warning sent to the user`,
        `**Strike 2 / 3** — Message deleted, final warning issued`,
        `**Strike 3 / 3** — Message deleted, user **softbanned**`,
        ``,
        `-# Staff with Manage Messages and Administrators are fully exempt · Warnings auto-delete after 10s`,
      ].join("\n")
    ));

  } else if (category === "general") {
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**Usage**`,
        `\`${prefix}help\` — Show the main help menu`,
        `\`${prefix}help <category>\` — View commands for a specific category`,
        `\`${prefix}ping\` — Check bot latency and API response time`,
        `\`${prefix}info\` — View bot stats, version, and uptime`,
        `\`${prefix}setprefix <prefix>\` — Change the bot prefix for this server`,
        `\`${prefix}afk [reason]\` — Set your AFK status (auto-clears when you send a message)`,
        `\`${prefix}serverinfo\` — View detailed server information`,
        `\`${prefix}servericon\` — Display the server's icon`,
        `\`${prefix}avatar [@user]\` — View a user's avatar`,
        `\`${prefix}banner [@user]\` — View a user's profile banner`,
        `\`${prefix}status [@user]\` — View a user's online status and activity`,
        `\`${prefix}snipe\` — View the last deleted message in the channel`,
        `\`${prefix}editsnipe\` — View the last edited message in the channel`,
      ].join("\n")
    ));
  }

  container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));

  if (commands.length > 0) {
    container.addTextDisplayComponents(
      new TextDisplayBuilder().setContent(`**Available Commands [${commands.length}]**`)
    );
    container.addTextDisplayComponents(
      new TextDisplayBuilder().setContent(commands.map(cmd => `\`${prefix}${cmd}\``).join(", "))
    );
  } else {
    container.addTextDisplayComponents(
      new TextDisplayBuilder().setContent(`*This module runs automatically — no commands needed.*`)
    );
  }

  return [container.toJSON()];
}

async function sendLog(client: Client, guildId: string, content: string): Promise<void> {
  const channelId = guildLogChannels.get(guildId);
  if (!channelId) return;
  try {
    const channel = (await client.channels.fetch(channelId)) as TextChannel;
    if (!channel?.isTextBased()) return;
    const timestamp = `<t:${Math.floor(Date.now() / 1000)}:T>`;
    const container = new ContainerBuilder().setAccentColor(0x5865f2);
    container.addTextDisplayComponents(
      new TextDisplayBuilder().setContent(`${content}\n-# ${timestamp}`)
    );
    await channel.send({ components: [container.toJSON()], flags: MessageFlags.IsComponentsV2 });
  } catch (err) {
    console.error("[Bot] sendLog error:", err);
  }
}

async function checkPerms(ctx: Message | ChatInputCommandInteraction, perm: bigint, permName: string): Promise<boolean> {
  const member = ctx instanceof Message ? ctx.member as GuildMember : ctx.guild?.members.cache.get((ctx as ChatInputCommandInteraction).user.id) as GuildMember;
  if (!member?.permissions.has(perm)) {
    const c = buildErrorContainer("No Permission", [`You need **${permName}** to use this command.`]);
    if (ctx instanceof Message) {
      await ctx.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    } else {
      await (ctx as ChatInputCommandInteraction).reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral });
    }
    return false;
  }
  return true;
}

async function handlePurge(ctx: Message | ChatInputCommandInteraction, amount: number, requestedBy: string): Promise<void> {
  const channel = ctx.channel as TextChannel;
  if (!channel) return;

  if (amount < 1 || amount > 1000) {
    const prefix = getPrefix(ctx.guild?.id);
    const c = buildErrorContainer("Invalid Amount", [
      "Please provide a number between **1** and **1000**.",
      `**Usage:** \`${prefix}purge <amount>\` or \`/purge <amount>\``,
    ]);
    if (ctx instanceof Message) await ctx.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    else await (ctx as ChatInputCommandInteraction).reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral });
    return;
  }

  if (ctx instanceof Message) await ctx.delete().catch(() => {});
  else await (ctx as ChatInputCommandInteraction).deferReply({ flags: MessageFlags.Ephemeral });

  let totalDeleted = 0;
  let remaining = amount;
  while (remaining > 0) {
    const batchSize = Math.min(remaining, 100);
    const fetched: Collection<string, Message> = await channel.messages.fetch({ limit: batchSize });
    if (fetched.size === 0) break;
    const twoWeeksAgo = Date.now() - 13 * 24 * 60 * 60 * 1000;
    const deletable = fetched.filter((m) => m.createdTimestamp > twoWeeksAgo);
    if (deletable.size === 0) break;
    const deleted = await channel.bulkDelete(deletable, true).catch(() => null);
    const count = deleted?.size ?? 0;
    totalDeleted += count;
    remaining -= count;
    if (count < batchSize) break;
    await new Promise((r) => setTimeout(r, 1000));
  }

  const successC = buildSuccessContainer(
    "Purge Complete",
    [`Deleted **${totalDeleted}** message${totalDeleted !== 1 ? "s" : ""}.`, `Requested by **${requestedBy}**`],
    "Messages older than 14 days cannot be bulk-deleted."
  );

  if (ctx instanceof Message) {
    const reply = await channel.send({ components: [successC.toJSON()], flags: MessageFlags.IsComponentsV2 });
    setTimeout(() => reply.delete().catch(() => {}), 5000);
  } else {
    await (ctx as ChatInputCommandInteraction).editReply({ components: [successC.toJSON()], flags: MessageFlags.IsComponentsV2 });
  }

  if (ctx.guild) await sendLog(ctx.client, ctx.guild.id, `<:white_dustbin:1482626410269905069> **Purge** | **${requestedBy}** deleted **${totalDeleted}** messages in <#${channel.id}>`);
}

async function handleWarnAction(ctx: Message | ChatInputCommandInteraction, targetId: string, targetTag: string, reason: string, moderator: string): Promise<void> {
  const warnCount = (userWarnings.get(targetId) ?? 0) + 1;
  userWarnings.set(targetId, warnCount);
  const c = buildWarnContainer("<:warning_white:1482646838472343755> User Warned", [
    `**User:** ${targetTag}`, `**Reason:** ${reason}`,
    `**Total Warnings:** ${warnCount}`, `**Warned by:** ${moderator}`,
  ]);
  if (ctx instanceof Message) await ctx.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
  else await (ctx as ChatInputCommandInteraction).reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
  try {
    const user = await ctx.client.users.fetch(targetId);
    await user.send({ components: [buildWarnContainer("<:warning_white:1482646838472343755> You have been warned", [`**Server:** ${ctx.guild?.name}`, `**Reason:** ${reason}`, `**Warning #${warnCount}**`]).toJSON()], flags: MessageFlags.IsComponentsV2 });
  } catch {}
  if (ctx.guild) await sendLog(ctx.client, ctx.guild.id, `<:white_headstaff:1482624814660452424> **Warn** | ${moderator} warned ${targetTag} — ${reason} (Warning #${warnCount})`);
}

async function handlePrefixCommand(message: Message): Promise<void> {
  const prefix = getPrefix(message.guild?.id);
  if (!message.content.startsWith(prefix)) return;

  const args = message.content.slice(prefix.length).trim().split(/\s+/);
  const command = args.shift()?.toLowerCase() ?? "";
  const guild = message.guild!;
  const member = message.member as GuildMember;
  const avatarUrl = message.client.user?.displayAvatarURL({ size: 512 }) ?? "";
  const userId = message.author.id;

  if (command === "help") {
    const categoryArg = args.join(" ").toLowerCase().trim();
    const resolvedCategory = categoryArg ? CATEGORY_NAME_MAP[categoryArg] : undefined;
    if (resolvedCategory) {
      const catReply = await message.reply({ components: buildCategoryInfoPanel(resolvedCategory, prefix), flags: MessageFlags.IsComponentsV2 });
      interactiveOwners.set(catReply.id, message.author.id);
      await sendLog(message.client, guild.id, `<:general:1482638327243866253> **Help** | ${message.author.tag} viewed category: ${CATEGORY_META[resolvedCategory]?.name ?? resolvedCategory}`);
    } else {
      const helpReply = await message.reply({ components: buildHelpMenu(prefix, avatarUrl), flags: MessageFlags.IsComponentsV2 });
      interactiveOwners.set(helpReply.id, message.author.id);
      await sendLog(message.client, guild.id, `<:general:1482638327243866253> **Help** | ${message.author.tag} opened the help menu`);
    }

  } else if (command === "ping") {
    const sent = await message.reply({ content: "Pinging...", fetchReply: true });
    const latency = sent.createdTimestamp - message.createdTimestamp;
    const c = buildInfoContainer("Pong!", [`**Round-trip:** ${latency}ms`, `**API latency:** ${Math.round(message.client.ws.ping)}ms`]);
    await sent.edit({ content: null, components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 } as never);
    await sendLog(message.client, guild.id, `<:general:1482638327243866253> **Ping** | ${message.author.tag} — ${latency}ms round-trip`);

  } else if (command === "info") {
    const up = Math.floor((message.client.uptime ?? 0) / 1000);
    const c = buildInfoContainer("Bot Info", [
      `**Name:** ${message.client.user?.tag}`,
      `**Owner:** Ayl`,
      `**Library:** discord.js v14`,
      `**Language:** TypeScript (Node.js)`,
      `**Uptime:** ${Math.floor(up / 3600)}h ${Math.floor((up % 3600) / 60)}m ${up % 60}s`,
      `**Servers:** ${message.client.guilds.cache.size}`,
      `**Ping:** ${Math.round(message.client.ws.ping)}ms`,
      `**Prefix:** \`${prefix}\``,
    ]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:general:1482638327243866253> **Info** | ${message.author.tag} checked bot info`);

  } else if (command === "setprefix") {
    if (!member.permissions.has(PermissionFlagsBits.ManageGuild)) {
      const c = buildErrorContainer("No Permission", ["You need **Manage Server** permission to change the prefix."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      return;
    }
    const newPrefix = args[0];
    if (!newPrefix || newPrefix.length > 5) {
      const c = buildErrorContainer("Invalid Prefix", ["Prefix must be 1–5 characters.", `**Usage:** \`${prefix}setprefix <new prefix>\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      return;
    }
    guildPrefixes.set(guild.id, newPrefix);
    const c = buildSuccessContainer("Prefix Updated", [
      `**New prefix:** \`${newPrefix}\``,
      `Commands now start with \`${newPrefix}\` (e.g. \`${newPrefix}help\`)`,
    ]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_settings:1482624838177914951> **Prefix Changed** | ${message.author.tag} set prefix to \`${newPrefix}\``);

  } else if (command === "purge") {
    if (!(await checkPerms(message, PermissionFlagsBits.ManageMessages, "Manage Messages"))) return;
    await handlePurge(message, parseInt(args[0] ?? "0", 10), message.author.tag);

  } else if (command === "warn") {
    if (!(await checkPerms(message, PermissionFlagsBits.ModerateMembers, "Moderate Members"))) return;
    const target = await resolveGuildMember(guild, args[0]);
    if (!target) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}warn <@user|id> [reason]\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    await handleWarnAction(message, target.id, target.user.tag, args.slice(1).join(" ") || "No reason provided", message.author.tag);

  } else if (command === "mute") {
    if (!(await checkPerms(message, PermissionFlagsBits.ModerateMembers, "Moderate Members"))) return;
    const target = await resolveGuildMember(guild, args[0]);
    if (!target) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}mute <@user|id> <duration> [reason]\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const durationArg = args[1];
    if (!durationArg) {
      const c = buildErrorContainer("Missing Duration", [`Usage: \`${prefix}mute @user <duration> [reason]\`\nExamples: \`1h\`, \`30m\`, \`1d\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const durationMs = ms(durationArg);
    if (!durationMs || durationMs < 1000 || durationMs > 2419200000) {
      const c = buildErrorContainer("Invalid Duration", ["Please provide a valid duration (e.g., 1h, 30m, 1d). Maximum is 28 days."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (target.roles.highest.position >= member.roles.highest.position) {
      const c = buildErrorContainer("Cannot Mute", ["You cannot mute this user. They have an equal or higher role than you."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (!target.moderatable) {
      const c = buildErrorContainer("Cannot Mute", ["I cannot mute this user. They may have a higher role than me."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const reason = args.slice(2).join(" ") || "No reason provided";
    await target.timeout(durationMs, reason);
    mutedUsers.add(target.id); setTimeout(() => mutedUsers.delete(target.id), durationMs);
    const c = buildSuccessContainer("User Muted", [`**User:** ${target.user.tag}`, `**Duration:** ${ms(durationMs, { long: true })}`, `**Reason:** ${reason}`, `**By:** ${message.author.tag}`]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Mute** | ${message.author.tag} muted ${target.user.tag} for ${ms(durationMs, { long: true })} — ${reason}`);

  } else if (command === "unmute") {
    if (!(await checkPerms(message, PermissionFlagsBits.ModerateMembers, "Moderate Members"))) return;
    const target = await resolveGuildMember(guild, args[0]);
    if (!target) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}unmute <@user|id>\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (target.roles.highest.position >= member.roles.highest.position) {
      const c = buildErrorContainer("Cannot Unmute", ["You cannot unmute this user. They have an equal or higher role than you."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (!target.isCommunicationDisabled()) {
      const c = buildWarnContainer("<:warning_white:1482646838472343755> User Not Muted", ["This user is not currently muted."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    await target.timeout(null); mutedUsers.delete(target.id);
    const c = buildSuccessContainer("User Unmuted", [`**User:** ${target.user.tag}`, `**By:** ${message.author.tag}`]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Unmute** | ${message.author.tag} unmuted ${target.user.tag}`);

  } else if (command === "kick") {
    if (!(await checkPerms(message, PermissionFlagsBits.KickMembers, "Kick Members"))) return;
    const target = await resolveGuildMember(guild, args[0]);
    if (!target) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}kick <@user|id> [reason]\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (target.roles.highest.position >= member.roles.highest.position) {
      const c = buildErrorContainer("Cannot Kick", ["You cannot kick this user. They have an equal or higher role than you."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (!target.kickable) {
      const c = buildErrorContainer("Cannot Kick", ["I cannot kick this user. They may have a higher role than me."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const reason = args.slice(1).join(" ") || "No reason provided";
    try { await target.send({ components: [buildErrorContainer("Kicked", [`**Server:** ${guild.name}`, `**Reason:** ${reason}`]).toJSON()], flags: MessageFlags.IsComponentsV2 }); } catch {}
    await target.kick(reason);
    const c = buildSuccessContainer("User Kicked", [`**User:** ${target.user.tag}`, `**Reason:** ${reason}`, `**By:** ${message.author.tag}`]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Kick** | ${message.author.tag} kicked ${target.user.tag} — ${reason}`);

  } else if (command === "ban") {
    if (!(await checkPerms(message, PermissionFlagsBits.BanMembers, "Ban Members"))) return;
    const { user: banTargetUser, member: banTargetMember } = await resolveUserAndMember(message.client, guild, args[0]);
    if (!banTargetUser) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}ban <@user|id> [reason]\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (banTargetMember && banTargetMember.roles.highest.position >= member.roles.highest.position) {
      const c = buildErrorContainer("Cannot Ban", ["You cannot ban this user. They have an equal or higher role than you."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (banTargetMember && !banTargetMember.bannable) {
      const c = buildErrorContainer("Cannot Ban", ["I cannot ban this user. They may have a higher role than me."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const reason = args.slice(1).join(" ") || "No reason provided";
    try { await banTargetUser.send({ components: [buildErrorContainer("Banned", [`**Server:** ${guild.name}`, `**Reason:** ${reason}`]).toJSON()], flags: MessageFlags.IsComponentsV2 }); } catch {}
    await guild.members.ban(banTargetUser, { reason, deleteMessageSeconds: 86400 });
    const c = buildSuccessContainer("User Banned", [`**User:** ${banTargetUser.tag}`, `**Reason:** ${reason}`, `**By:** ${message.author.tag}`]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Ban** | ${message.author.tag} banned ${banTargetUser.tag} — ${reason}`);

  } else if (command === "unban") {
    if (!(await checkPerms(message, PermissionFlagsBits.BanMembers, "Ban Members"))) return;
    const userId = args[0];
    if (!userId) {
      const c = buildErrorContainer("Missing User ID", [`Usage: \`${prefix}unban <userId>\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const bannedEntry = await guild.bans.fetch(userId).catch(() => null);
    if (!bannedEntry) {
      const c = buildWarnContainer("<:warning_white:1482646838472343755> User Not Banned", ["This user is not banned from the server."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    await guild.members.unban(userId, `Unbanned by ${message.author.tag}`);
    const c = buildSuccessContainer("User Unbanned", [`**User:** ${bannedEntry.user.tag}`, `**By:** ${message.author.tag}`]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Unban** | ${message.author.tag} unbanned ${bannedEntry.user.tag} (ID: ${userId})`);

  } else if (command === "setlog") {
    if (!(await checkPerms(message, PermissionFlagsBits.Administrator, "Administrator"))) return;
    const channel = message.mentions.channels?.first() as TextChannel | undefined;
    if (!channel) {
      const c = buildErrorContainer("Missing Channel", [`Usage: \`${prefix}setlog #channel\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    guildLogChannels.set(guild.id, channel.id);
    const c = buildSuccessContainer("Log Channel Set", [
      `Security logs will be sent to <#${channel.id}>`,
      `**Set by:** ${message.author.tag}`,
      `-# All moderation events, auto-mod actions, and security alerts will be logged here.`,
    ]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_settings:1482624838177914951> **Log Channel Configured** | ${message.author.tag} set this channel as the security log`);

  } else if (command === "lockdown" || command === "lock") {
    if (!(await checkPerms(message, PermissionFlagsBits.ManageChannels, "Manage Channels"))) return;
    const ch = (message.mentions.channels?.first() ?? message.channel) as TextChannel;
    const lockReason = args.filter(a => !a.startsWith("<#")).join(" ") || "No reason provided";
    await ch.permissionOverwrites.edit(guild.roles.everyone, { SendMessages: false }, { reason: lockReason });
    const c = buildWarnContainer("<:white_lock:1482624941915508759> Channel Locked", [`**Channel:** <#${ch.id}>`, `**Locked by:** ${message.author.tag}`, `**Reason:** ${lockReason}`, `Use \`${prefix}unlock\` to re-open.`]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_lock:1482624941915508759> **Lockdown** | ${message.author.tag} locked <#${ch.id}>`);

  } else if (command === "unlock") {
    if (!(await checkPerms(message, PermissionFlagsBits.ManageChannels, "Manage Channels"))) return;
    const ch = (message.mentions.channels?.first() ?? message.channel) as TextChannel;
    await ch.permissionOverwrites.edit(guild.roles.everyone, { SendMessages: null });
    const c = buildSuccessContainer("<:white_lock:1482624941915508759> Channel Unlocked", [`**Channel:** <#${ch.id}>`, `**Unlocked by:** ${message.author.tag}`]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_lock:1482624941915508759> **Unlock** | ${message.author.tag} unlocked <#${ch.id}>`);

  } else if (command === "raid") {
    if (!(await checkPerms(message, PermissionFlagsBits.Administrator, "Administrator"))) return;
    const current = guildRaidMode.get(guild.id) ?? false;
    guildRaidMode.set(guild.id, !current);
    if (!current) {
      await guild.setVerificationLevel(4).catch(() => {});
      const c = buildErrorContainer("Raid Mode ENABLED", ["Verification → **Highest**.", `Use \`${prefix}raid\` again to disable.`]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Raid Mode ENABLED** by ${message.author.tag}`);
    } else {
      await guild.setVerificationLevel(1).catch(() => {});
      const c = buildSuccessContainer("Raid Mode DISABLED", ["Verification restored."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Raid Mode DISABLED** by ${message.author.tag}`);
    }

  } else if (command === "setquarantine" || command === "sq") {
    if (!(await checkPerms(message, PermissionFlagsBits.Administrator, "Administrator"))) return;
    const role = message.mentions.roles?.first();
    if (!role) {
      const c = buildErrorContainer("Missing Role", [`**Usage:** \`${prefix}setquarantine @role\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      return;
    }
    await role.setPermissions(0n, "Set as quarantine role — all permissions removed").catch(() => {});
    guildQuarantineRoles.set(guild.id, role.id);
    applyQuarantineChannelOverwrites(guild, role.id).catch(() => {});
    const c = buildSuccessContainer("Quarantine Role Set", [
      `**Role:** <@&${role.id}>`,
      `All permissions have been removed from this role.`,
      `Channel restrictions (no messages, no VC, no reactions) are being applied to all channels.`,
      `Use \`${prefix}quarantine @user [reason]\` to quarantine members.`,
    ]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_lock:1482624941915508759> **Quarantine Role Set** | ${message.author.tag} set <@&${role.id}> as quarantine role — channel restrictions applied`);

  } else if (command === "quarantine" || command === "q") {
    if (!(await checkPerms(message, PermissionFlagsBits.ModerateMembers, "Moderate Members"))) return;
    const roleId = guildQuarantineRoles.get(guild.id);
    if (!roleId) {
      const c = buildErrorContainer("No Quarantine Role", [`Set one first with \`${prefix}setquarantine @role\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      return;
    }
    const target = await resolveGuildMember(guild, args[0]);
    if (!target) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}quarantine <@user|id> [reason]\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const reason = args.slice(1).join(" ") || "No reason provided";
    const prevRoles = target.roles.cache.filter(r => r.id !== guild.id && r.id !== roleId).map(r => r.id);
    quarantinedUsers.set(`${target.id}-${guild.id}`, prevRoles);
    await target.roles.set([roleId], `Quarantined by ${message.author.tag}: ${reason}`);
    trackQuarantineSoftban(guild.id, target.id);
    softbanQuarantinedUser(guild, target.id, `Quarantined by ${message.author.tag}: ${reason}`).catch(() => {});
    const c = buildWarnContainer("User Quarantined", [
      `**User:** ${target.user.tag}`,
      `**Reason:** ${reason}`,
      `**By:** ${message.author.tag}`,
      `All roles removed, quarantine role assigned, and softbanned (messages purged).`,
      `If they rejoin, the quarantine role will be automatically reapplied.`,
    ]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_lock:1482624941915508759> **Quarantine** | ${message.author.tag} quarantined & softbanned ${target.user.tag} — ${reason} · Will be re-quarantined on rejoin`);

  } else if (command === "unquarantine" || command === "uq") {
    if (!(await checkPerms(message, PermissionFlagsBits.ModerateMembers, "Moderate Members"))) return;
    const target = await resolveGuildMember(guild, args[0]);
    if (!target) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}unquarantine <@user|id>\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const key = `${target.id}-${guild.id}`;
    const prevRoles = quarantinedUsers.get(key) ?? [];
    quarantinedUsers.delete(key);
    guildSoftbannedQuarantined.get(guild.id)?.delete(target.id);
    const rolesToRestore = prevRoles.filter(id => guild.roles.cache.has(id));
    await target.roles.set(rolesToRestore, `Unquarantined by ${message.author.tag}`);
    const c = buildSuccessContainer("User Unquarantined", [
      `**User:** ${target.user.tag}`,
      `**By:** ${message.author.tag}`,
      `Previous roles restored. Rejoin tracking removed.`,
    ]);
    await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_lock:1482624941915508759> **Unquarantine** | ${message.author.tag} unquarantined ${target.user.tag}`);

  } else if (command === "block") {
    if (!(await checkPerms(message, PermissionFlagsBits.ModerateMembers, "Moderate Members"))) return;
    const target = await resolveGuildMember(guild, args[0]);
    if (!target) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}block <@user|id> [reason]\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (target.roles.highest.position >= member.roles.highest.position) {
      const c = buildErrorContainer("Cannot Block", ["You cannot block this user. They have an equal or higher role than you."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (!target.manageable) {
      const c = buildErrorContainer("Cannot Block", ["I cannot block this user. They may have a higher role than me."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const blockReason = args.slice(1).join(" ") || "No reason provided";
    await (message.channel as TextChannel).permissionOverwrites.create(target, { SendMessages: false }, { reason: blockReason } as never);
    const cBlock = buildWarnContainer("User Blocked", [`**User:** ${target.user.tag}`, `**Channel:** <#${message.channel.id}>`, `**Reason:** ${blockReason}`]);
    await message.reply({ components: [cBlock.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Block** | ${message.author.tag} blocked ${target.user.tag} in <#${message.channel.id}>`);

  } else if (command === "unblock") {
    if (!(await checkPerms(message, PermissionFlagsBits.ModerateMembers, "Moderate Members"))) return;
    const target = await resolveGuildMember(guild, args[0]);
    if (!target) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}unblock <@user|id>\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    await (message.channel as TextChannel).permissionOverwrites.delete(target);
    const cUnblock = buildSuccessContainer("User Unblocked", [`**User:** ${target.user.tag}`, `**Channel:** <#${message.channel.id}>`]);
    await message.reply({ components: [cUnblock.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Unblock** | ${message.author.tag} unblocked ${target.user.tag} in <#${message.channel.id}>`);

  } else if (command === "rolegive" || command === "giverole" || command === "addrole" || command === "ar") {
    if (!(await checkPerms(message, PermissionFlagsBits.ManageRoles, "Manage Roles"))) return;
    const rgTarget = await resolveGuildMember(guild, args[0]);
    if (!rgTarget) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}rolegive <@user|id> <@role|id|name>\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const rgRole = resolveRole(guild, args[1]);
    if (!rgRole) {
      const c = buildErrorContainer("Role Not Found", ["Please provide a valid role mention, ID, or name."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (rgRole.position >= guild.members.me!.roles.highest.position) {
      const c = buildErrorContainer("Role Too High", ["I cannot manage this role as it is higher than or equal to my highest role."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (message.author.id !== guild.ownerId && rgRole.position >= member.roles.highest.position) {
      const c = buildErrorContainer("Role Too High", ["You cannot manage a role that is higher than or equal to your highest role."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (rgTarget.roles.cache.has(rgRole.id)) {
      const c = buildWarnContainer("<:warning_white:1482646838472343755> Already Assigned", ["User already has this role."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    await rgTarget.roles.add(rgRole, `[ROLEGIVE] By ${message.author.tag}`);
    const cRg = buildSuccessContainer("Role Given", [`**User:** ${rgTarget.user.tag}`, `**Role:** ${rgRole.name}`, `**Given by:** ${message.author.tag}`]);
    await message.reply({ components: [cRg.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:roles:1482624970109616170> **Role Given** | ${message.author.tag} gave ${rgRole.name} to ${rgTarget.user.tag}`);

  } else if (command === "roleremove" || command === "removerole" || command === "takerole" || command === "rr") {
    if (!(await checkPerms(message, PermissionFlagsBits.ManageRoles, "Manage Roles"))) return;
    const rrTarget = await resolveGuildMember(guild, args[0]);
    if (!rrTarget) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}roleremove <@user|id> <@role|id|name>\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const rrRole = resolveRole(guild, args[1]);
    if (!rrRole) {
      const c = buildErrorContainer("Role Not Found", ["Please provide a valid role mention, ID, or name."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (rrRole.position >= guild.members.me!.roles.highest.position) {
      const c = buildErrorContainer("Role Too High", ["I cannot manage this role as it is higher than or equal to my highest role."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (message.author.id !== guild.ownerId && rrRole.position >= member.roles.highest.position) {
      const c = buildErrorContainer("Role Too High", ["You cannot manage a role that is higher than or equal to your highest role."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (!rrTarget.roles.cache.has(rrRole.id)) {
      const c = buildWarnContainer("<:warning_white:1482646838472343755> Role Not Found", ["User does not have this role."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    await rrTarget.roles.remove(rrRole, `[ROLEREMOVE] By ${message.author.tag}`);
    const cRr = buildSuccessContainer("Role Removed", [`**User:** ${rrTarget.user.tag}`, `**Role:** ${rrRole.name}`, `**Removed by:** ${message.author.tag}`]);
    await message.reply({ components: [cRr.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:roles:1482624970109616170> **Role Removed** | ${message.author.tag} removed ${rrRole.name} from ${rrTarget.user.tag}`);

  } else if (command === "slowmode") {
    if (!(await checkPerms(message, PermissionFlagsBits.ManageChannels, "Manage Channels"))) return;
    const smCh = (message.mentions.channels?.first() ?? message.channel) as TextChannel;
    const smArg = args.find(a => !a.startsWith("<"));
    if (!smArg) {
      if (smCh.rateLimitPerUser > 0) {
        await smCh.setRateLimitPerUser(0);
        const c = buildSuccessContainer("Slowmode Disabled", [`**Channel:** <#${smCh.id}>`, `**By:** ${message.author.tag}`]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
      } else {
        const c = buildWarnContainer("<:warning_white:1482646838472343755> No Slowmode Active", ["Provide a duration in seconds to enable it."]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
      }
    }
    const smSecs = parseInt(smArg);
    if (isNaN(smSecs) || smSecs < 0 || smSecs > 21600) {
      const c = buildErrorContainer("Invalid Duration", ["Please provide a valid duration in seconds (0–21600)."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    await smCh.setRateLimitPerUser(smSecs);
    const cSm = buildSuccessContainer(smSecs === 0 ? "Slowmode Disabled" : "Slowmode Enabled", [`**Channel:** <#${smCh.id}>`, `**Duration:** ${smSecs === 0 ? "Disabled" : `${smSecs}s`}`, `**By:** ${message.author.tag}`]);
    await message.reply({ components: [cSm.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_settings:1482624838177914951> **Slowmode** | ${message.author.tag} set slowmode to ${smSecs}s in <#${smCh.id}>`);

  } else if (command === "softban") {
    if (!(await checkPerms(message, PermissionFlagsBits.BanMembers, "Ban Members"))) return;
    const { user: sbUser, member: sbMember } = await resolveUserAndMember(message.client, guild, args[0]);
    if (!sbUser) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}softban <@user|id> [reason]\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (sbMember && sbMember.roles.highest.position >= member.roles.highest.position) {
      const c = buildErrorContainer("Cannot Softban", ["You cannot softban this user. They have an equal or higher role than you."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (sbMember && !sbMember.bannable) {
      const c = buildErrorContainer("Cannot Softban", ["I cannot softban this user. They may have a higher role than me."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const sbReason = args.slice(1).join(" ") || "No reason provided";
    await guild.members.ban(sbUser, { deleteMessageSeconds: 86400, reason: `[SOFTBAN] ${sbReason}` });
    await guild.members.unban(sbUser, "Softban — auto unban");
    const cSb = buildSuccessContainer("User Softbanned", [`**User:** ${sbUser.tag}`, `**Moderator:** ${message.author.tag}`, `**Reason:** ${sbReason}`, `**Messages Deleted:** Last 1 day(s)`]);
    await message.reply({ components: [cSb.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Softban** | ${message.author.tag} softbanned ${sbUser.tag} — ${sbReason}`);

  } else if (command === "tempban") {
    if (!(await checkPerms(message, PermissionFlagsBits.BanMembers, "Ban Members"))) return;
    const { user: tbUser, member: tbMember } = await resolveUserAndMember(message.client, guild, args[0]);
    if (!tbUser) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}tempban <@user|id> <duration> [reason]\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const tbDurArg = args[1];
    if (!tbDurArg) {
      const c = buildErrorContainer("Missing Duration", [`Usage: \`${prefix}tempban <@user|id> <duration> [reason]\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const tbDurMs = ms(tbDurArg);
    if (!tbDurMs || tbDurMs < 1000) {
      const c = buildErrorContainer("Invalid Duration", ["Please provide a valid duration (e.g., 1h, 30m, 7d)."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (tbMember && tbMember.roles.highest.position >= member.roles.highest.position) {
      const c = buildErrorContainer("Cannot Ban", ["You cannot ban this user. They have an equal or higher role than you."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (tbMember && !tbMember.bannable) {
      const c = buildErrorContainer("Cannot Ban", ["I cannot ban this user. They may have a higher role than me."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const tbReason = args.slice(2).join(" ") || "No reason provided";
    await guild.members.ban(tbUser, { deleteMessageSeconds: 86400, reason: `[TEMPBAN ${ms(tbDurMs, { long: true })}] ${tbReason}` });
    setTimeout(async () => { try { await guild.members.unban(tbUser, "Tempban expired"); } catch {} }, tbDurMs);
    const cTb = buildSuccessContainer("User Temporarily Banned", [`**User:** ${tbUser.tag}`, `**Duration:** ${ms(tbDurMs, { long: true })}`, `**Moderator:** ${message.author.tag}`, `**Reason:** ${tbReason}`]);
    await message.reply({ components: [cTb.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_headstaff:1482624814660452424> **Tempban** | ${message.author.tag} tempbanned ${tbUser.tag} for ${ms(tbDurMs, { long: true })} — ${tbReason}`);

  } else if (command === "temprole") {
    if (!(await checkPerms(message, PermissionFlagsBits.ManageRoles, "Manage Roles"))) return;
    const trTarget = await resolveGuildMember(guild, args[0]);
    if (!trTarget) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}temprole <@user|id> <@role|id|name> <duration>\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const trRole = resolveRole(guild, args[1]);
    if (!trRole) {
      const c = buildErrorContainer("Role Not Found", ["Please provide a valid role mention, ID, or name."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const trDurArg = args[2];
    if (!trDurArg) {
      const c = buildErrorContainer("Missing Duration", [`Usage: \`${prefix}temprole <@user|id> <@role|id|name> <duration>\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const trDurMs = ms(trDurArg);
    if (!trDurMs || trDurMs < 1000) {
      const c = buildErrorContainer("Invalid Duration", ["Please provide a valid duration (e.g., 1h, 30m, 1d)."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (trRole.position >= guild.members.me!.roles.highest.position) {
      const c = buildErrorContainer("Role Too High", ["I cannot manage this role as it is higher than or equal to my highest role."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    if (trTarget.roles.cache.has(trRole.id)) {
      const c = buildWarnContainer("<:warning_white:1482646838472343755> Already Assigned", ["User already has this role."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    await trTarget.roles.add(trRole, `[TEMPROLE ${ms(trDurMs, { long: true })}]`);
    setTimeout(async () => { try { const m2 = await guild.members.fetch(trTarget.id).catch(() => null); if (m2?.roles.cache.has(trRole.id)) await m2.roles.remove(trRole, "Temp role expired"); } catch {} }, trDurMs);
    const cTr = buildSuccessContainer("Temporary Role Added", [`**User:** ${trTarget.user.tag}`, `**Role:** ${trRole.name}`, `**Duration:** ${ms(trDurMs, { long: true })}`, `**Added by:** ${message.author.tag}`]);
    await message.reply({ components: [cTr.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:roles:1482624970109616170> **Temprole** | ${message.author.tag} gave ${trRole.name} to ${trTarget.user.tag} for ${ms(trDurMs, { long: true })}`);

  } else if (command === "unblind") {
    if (!(await checkPerms(message, PermissionFlagsBits.ManageChannels, "Manage Channels"))) return;
    const ubTarget = await resolveGuildMember(guild, args[0]);
    if (!ubTarget) {
      const c = buildErrorContainer("User Not Found", [`Usage: \`${prefix}unblind <@user|id> [#channel]\``]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const ubCh = (message.mentions.channels?.first() ?? message.channel) as TextChannel;
    await ubCh.permissionOverwrites.delete(ubTarget);
    const cUb = buildSuccessContainer("User Unblinded", [`**User:** ${ubTarget.user.tag}`, `**Channel:** <#${ubCh.id}>`]);
    await message.reply({ components: [cUb.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:white_lock:1482624941915508759> **Unblind** | ${message.author.tag} unblinded ${ubTarget.user.tag} in <#${ubCh.id}>`);

  } else if (command === "filter") {
    if (!(await checkPerms(message, PermissionFlagsBits.ManageGuild, "Manage Server"))) return;
    const sub = args[0]?.toLowerCase();
    if (sub === "add") {
      const rawInput = args.slice(1).join(" ");
      if (!rawInput.trim()) {
        const c = buildErrorContainer("Missing Word", [`Usage: \`${prefix}filter add <word>\` or \`${prefix}filter add word1, word2, word3\``]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
      }
      const newWords = rawInput.split(",").map(w => w.trim().toLowerCase()).filter(w => w.length > 0);
      const existing = guildCustomBadWords.get(guild.id) ?? [];
      const duplicates = newWords.filter(w => existing.includes(w) || BAD_WORDS.includes(w));
      const toAdd = newWords.filter(w => !existing.includes(w) && !BAD_WORDS.includes(w));
      if (toAdd.length === 0) {
        const c = buildWarnContainer("<:warning_white:1482646838472343755> Already Filtered", [
          `All provided word${newWords.length > 1 ? "s are" : " is"} already in the filter: ${duplicates.map(w => `\`${w}\``).join(", ")}`,
        ]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
      }
      guildCustomBadWords.set(guild.id, [...existing, ...toAdd]);
      const lines = [`Added **${toAdd.length}** word${toAdd.length > 1 ? "s" : ""}: ${toAdd.map(w => `\`${w}\``).join(", ")}`];
      if (duplicates.length > 0) lines.push(`Already filtered (skipped): ${duplicates.map(w => `\`${w}\``).join(", ")}`);
      lines.push(`**Total filtered words:** ${existing.length + toAdd.length}`);
      const c = buildSuccessContainer("Words Added to Filter", lines);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      await sendLog(message.client, guild.id, `<:filters:1482624862450090006> **Filter Add** | ${message.author.tag} added ${toAdd.map(w => `\`${w}\``).join(", ")} to the word filter`);
    } else if (sub === "remove") {
      const word = args[1]?.toLowerCase();
      if (!word) {
        const c = buildErrorContainer("Missing Word", [`Usage: \`${prefix}filter remove <word>\` or \`${prefix}filter remove all\``]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
      }
      if (word === "all") {
        const existing = guildCustomBadWords.get(guild.id) ?? [];
        const count = existing.length;
        if (count === 0) {
          const c = buildWarnContainer("<:warning_white:1482646838472343755> Filter Empty", [`There are no filtered words to remove.`]);
          await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
        }
        guildCustomBadWords.set(guild.id, []);
        const c = buildSuccessContainer("Filter Cleared", [`All **${count}** filtered word${count > 1 ? "s have" : " has"} been removed.`]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
        await sendLog(message.client, guild.id, `<:filters:1482624862450090006> **Filter Clear** | ${message.author.tag} removed all ${count} words from the word filter`);
      } else {
        const existing = guildCustomBadWords.get(guild.id) ?? [];
        if (!existing.includes(word)) {
          const c = buildWarnContainer("<:warning_white:1482646838472343755> Not in Filter", [`\`${word}\` is not in your custom word filter.`]);
          await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
        }
        guildCustomBadWords.set(guild.id, existing.filter(w => w !== word));
        const c = buildSuccessContainer("Word Removed from Filter", [`\`${word}\` has been removed from the word filter.`]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
        await sendLog(message.client, guild.id, `<:filters:1482624862450090006> **Filter Remove** | ${message.author.tag} removed \`${word}\` from the word filter`);
      }
    } else if (sub === "list") {
      const custom = guildCustomBadWords.get(guild.id) ?? [];
      const c = buildInfoContainer("Word Filter", [
        `**Filtered words (${custom.length}):** ${custom.length > 0 ? custom.map(w => `\`${w}\``).join(", ") : "None"}`,
      ]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    } else {
      const c = buildInfoContainer("Filter Command Usage", [
        `\`${prefix}filter add <word>\` — Add a word to be auto-deleted`,
        `\`${prefix}filter add word1, word2, word3\` — Add multiple at once`,
        `\`${prefix}filter remove <word>\` — Remove a specific word`,
        `\`${prefix}filter remove all\` — Clear all filtered words`,
        `\`${prefix}filter list\` — View all filtered words`,
      ]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    }

  } else if (command === "whitelist" || command === "wl") {
    if (!(await checkPerms(message, PermissionFlagsBits.Administrator, "Administrator"))) return;
    const sub = args[0]?.toLowerCase();

    if (sub === "list") {
      const guildMap = guildWhitelist.get(guild.id);
      if (!guildMap || guildMap.size === 0) {
        const c = buildInfoContainer("Whitelist", ["No users are currently whitelisted."]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
      }
      const lines: string[] = [];
      for (const t of WL_TYPES) {
        const members = [...guildMap.entries()].filter(([, s]) => s.has(t)).map(([id]) => `<@${id}>`);
        lines.push(`**${WL_LABELS[t]} (${members.length})**`);
        if (members.length > 0) lines.push(...members.map(m => `› ${m}`));
        else lines.push(`-# No members whitelisted`);
        lines.push("");
      }
      const c = buildInfoContainer("Whitelist Overview", lines.slice(0, -1));
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });

    } else {
      const argUser = sub === "add" || sub === "remove" ? args[1] : args[0];
      const wlTarget = argUser ? await resolveGuildMember(guild, argUser) : null;
      if (!wlTarget) {
        const c = buildInfoContainer("Whitelist — Usage", [
          `\`${prefix}wl @user\` — Open interactive whitelist panel`,
          `\`${prefix}whitelist list\` — View all whitelisted users by category`,
          ``,
          `-# Requires **Administrator** permission.`,
        ]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
      }
      const currentTypes = getUserWLTypes(guild.id, wlTarget.id);
      const wlReply = await message.reply({ components: buildWhitelistInteractive(wlTarget.id, wlTarget.user.tag, currentTypes), flags: MessageFlags.IsComponentsV2 });
      interactiveOwners.set(wlReply.id, message.author.id);
    }

  } else if (command === "setupautomod") {
    if (!(await checkPerms(message, PermissionFlagsBits.Administrator, "Administrator"))) return;
    try {
      const existingRules = await guild.autoModerationRules.fetch();
      const customWords = guildCustomBadWords.get(guild.id) ?? [];
      const allWords = [...BAD_WORDS, ...customWords].filter(w => w.length >= 1 && w.length <= 60).slice(0, 1000);

      const kwExisting = existingRules.find(r => r.name === "Wisteria — Keyword Filter");
      if (kwExisting) {
        await kwExisting.edit({ triggerMetadata: { keywordFilter: allWords } });
      } else {
        await guild.autoModerationRules.create({
          name: "Wisteria — Keyword Filter",
          eventType: AutoModerationRuleEventType.MessageSend,
          triggerType: AutoModerationRuleTriggerType.Keyword,
          triggerMetadata: { keywordFilter: allWords },
          actions: [{ type: AutoModerationActionType.BlockMessage, metadata: { customMessage: "Message blocked by Wisteria Security Bot" } }],
          enabled: true,
        });
      }

      const mentionByName = existingRules.find(r => r.name === "Wisteria — Mention Spam");
      const mentionByType = existingRules.find(r => r.triggerType === AutoModerationRuleTriggerType.MentionSpam);
      const mentionExisting = mentionByName ?? mentionByType;
      if (mentionExisting) {
        await mentionExisting.edit({
          name: "Wisteria — Mention Spam",
          triggerMetadata: { mentionTotalLimit: MAX_MENTIONS, mentionRaidProtectionEnabled: true },
          actions: [{ type: AutoModerationActionType.BlockMessage, metadata: { customMessage: "Too many mentions — blocked by Wisteria Security Bot" } }],
          enabled: true,
        }).catch(() => {});
      } else {
        await guild.autoModerationRules.create({
          name: "Wisteria — Mention Spam",
          eventType: AutoModerationRuleEventType.MessageSend,
          triggerType: AutoModerationRuleTriggerType.MentionSpam,
          triggerMetadata: { mentionTotalLimit: MAX_MENTIONS, mentionRaidProtectionEnabled: true },
          actions: [{ type: AutoModerationActionType.BlockMessage, metadata: { customMessage: "Too many mentions — blocked by Wisteria Security Bot" } }],
          enabled: true,
        });
      }

      await guild.setExplicitContentFilter(EXPLICIT_CONTENT_FILTER_DISABLED, "Wisteria NSFW protection is handling explicit content scanning").catch(() => {});

      const amContainer = new ContainerBuilder().setAccentColor(0xf79cdd);
      amContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(
        `## <:white_settings:1482624838177914951> AutoMod Configured\n-# All rules are now active and enforcing in this server.`
      ));
      amContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
      amContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(
        [
          `**Keyword Filter** — ${allWords.length} words monitored`,
          `**Mention Spam** — blocks ${MAX_MENTIONS}+ mentions per message`,
          `**NSFW Scanner** — bot-level control, Clyde filter disabled`,
        ].join("\n")
      ));
      amContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
      amContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(
        `-# These rules are now active via Wisteria Security.`
      ));
      await message.reply({ components: [amContainer.toJSON()], flags: MessageFlags.IsComponentsV2 });
      await sendLog(message.client, guild.id, `<:white_settings:1482624838177914951> **AutoMod Setup** | ${message.author.tag} configured AutoMod rules and disabled Discord's native NSFW filter`);
    } catch (err) {
      const c = buildErrorContainer("AutoMod Setup Failed", [
        "Could not create AutoMod rules.",
        "Make sure I have **Manage Server** permission.",
        `Error: ${(err as Error).message}`,
      ]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    }

  } else if (command === "vp") {
    if (!(await checkPerms(message, PermissionFlagsBits.Administrator, "Administrator"))) return;
    const sub = args[0]?.toLowerCase();
    if (sub === "enable") {
      if (!guildQuarantineRoles.get(guild.id)) {
        const c = buildWarnContainer("<:warning_white:1482646838472343755> No Quarantine Role", [
          `Set a quarantine role first: \`${prefix}setquarantine @role\``,
          `Vanity Protection requires a quarantine role to punish unauthorized changes.`,
        ]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
      }
      const vanityCode = guild.vanityURLCode;
      if (!vanityCode) {
        const c = buildWarnContainer("<:warning_white:1482646838472343755> No Vanity URL", ["This server does not have a vanity URL. Vanity URLs require **Level 3** server boosting."]);
        await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
      }
      guildVanityProtection.set(guild.id, true);
      guildVanityCode.set(guild.id, vanityCode);
      const c = buildSuccessContainer("<:link:1482646144742854777> Vanity Protection Enabled", [
        `**Vanity URL:** discord.gg/${vanityCode}`,
        `Anyone who changes this URL without the **Vanity Whitelist** will be **auto-quarantined** and the URL will be **restored**.`,
        `**Enabled by:** ${message.author.tag}`,
      ]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      await sendLog(message.client, guild.id, `<:white_lock:1482624941915508759> **Vanity Protection ENABLED** | ${message.author.tag} | Protecting discord.gg/${vanityCode}`);
    } else if (sub === "disable") {
      guildVanityProtection.set(guild.id, false);
      const c = buildInfoContainer("<:link:1482646144742854777> Vanity Protection Disabled", [
        `Vanity URL changes will no longer be monitored.`,
        `**Disabled by:** ${message.author.tag}`,
      ]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      await sendLog(message.client, guild.id, `<:white_lock:1482624941915508759> **Vanity Protection DISABLED** | ${message.author.tag}`);
    } else {
      const isEnabled = guildVanityProtection.get(guild.id) ?? false;
      const protectedCode = guildVanityCode.get(guild.id);
      const c = buildInfoContainer("<:link:1482646144742854777> Vanity Protection", [
        `**Status:** ${isEnabled ? "Enabled" : "Disabled"}`,
        protectedCode ? `**Protected URL:** discord.gg/${protectedCode}` : `**Protected URL:** Not set`,
        ``,
        `\`${prefix}vp enable\` — Enable vanity protection`,
        `\`${prefix}vp disable\` — Disable vanity protection`,
      ]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    }

  } else if (command === "serverinfo" || command === "si") {
    const owner = await guild.fetchOwner().catch(() => null);
    const createdAt = Math.floor(guild.createdTimestamp / 1000);
    const verificationLevels = ["None", "Low", "Medium", "High", "Highest"];
    const boostTier = guild.premiumTier;
    const boostCount = guild.premiumSubscriptionCount ?? 0;
    const totalChannels = guild.channels.cache.size;
    const textChannels = guild.channels.cache.filter(c => c.type === 0).size;
    const voiceChannels = guild.channels.cache.filter(c => c.type === 2).size;
    const categoryChannels = guild.channels.cache.filter(c => c.type === 4).size;
    const totalRoles = guild.roles.cache.size - 1;
    const totalEmojis = guild.emojis.cache.size;
    const totalStickers = guild.stickers.cache.size;
    const allMembers = await guild.members.fetch();
    const botCount = allMembers.filter(m => m.user.bot).size;
    const humanCount = allMembers.filter(m => !m.user.bot).size;
    const memberCount = botCount + humanCount;
    const bannerUrl = guild.bannerURL({ size: 4096, extension: "png" });

    const siContainer = new ContainerBuilder().setAccentColor(0xf79cdd);
    siContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(`## <:server_info:1482666926898417708> ${guild.name}`));
    siContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    siContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      [
        `**Owner:** ${owner ? owner.user.tag : "Unknown"} (<@${guild.ownerId}>)`,
        `**Server ID:** \`${guild.id}\``,
        `**Created:** <t:${createdAt}:D> (<t:${createdAt}:R>)`,
        `**Verification:** ${verificationLevels[guild.verificationLevel] ?? "Unknown"}`,
        ``,
        `**<:members:1482669485558333573> Members:** ${memberCount} total (${humanCount} humans, ${botCount} bots)`,
        `**<:chat_white:1482669519255109753> Channels:** ${totalChannels} total (${textChannels} text, ${voiceChannels} voice, ${categoryChannels} categories)`,
        `**<:roles:1482624970109616170> Roles:** ${totalRoles}`,
        ``,
        `**<:emoji_19:1482672304029962291> Emojis:** ${totalEmojis} | **<:white_sticker:1482670595505127454> Stickers:** ${totalStickers}`,
        ``,
        `**<:white_booster:1482667414670934050> Boost Tier:** ${boostTier} (${boostCount} boosts)`,
      ].join("\n")
    ));
    siContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      guild.vanityURLCode ? `**<:link:1482646144742854777> Vanity URL:** discord.gg/${guild.vanityURLCode}` : `**<:link:1482646144742854777> Vanity URL:** Not set`
    ));
    if (bannerUrl) {
      siContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
      siContainer.addMediaGalleryComponents(
        new MediaGalleryBuilder().addItems(
          new MediaGalleryItemBuilder().setURL(bannerUrl).setDescription(`${guild.name} banner`)
        )
      );
    }
    await message.reply({ components: [siContainer.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:general:1482638327243866253> **Server Info** | ${message.author.tag} checked server info`);

  } else if (command === "servericon" || command === "sav") {
    const iconUrl = guild.iconURL({ size: 4096, extension: "png" });
    if (!iconUrl) {
      const c = buildWarnContainer("<:warning_white:1482646838472343755> No Server Icon", ["This server does not have an icon set."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const container = new ContainerBuilder().setAccentColor(0xf79cdd);
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(`## ${guild.name} — Server Icon`));
    container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    container.addMediaGalleryComponents(
      new MediaGalleryBuilder().addItems(
        new MediaGalleryItemBuilder().setURL(iconUrl).setDescription(`${guild.name} icon`)
      )
    );
    container.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(`[Open full size](${iconUrl})`));
    await message.reply({ components: [container.toJSON()], flags: MessageFlags.IsComponentsV2 });
    await sendLog(message.client, guild.id, `<:general:1482638327243866253> **Server Icon** | ${message.author.tag} viewed the server icon`);

  } else if (command === "snipe") {
    const list = snipeCache.get(message.channel.id);
    const validList = list?.filter(s => Date.now() - s.deletedAt < SNIPE_TTL_MS) ?? [];
    if (validList.length === 0) {
      const c = buildInfoContainer("Snipe", ["No recently deleted messages found in this channel."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await message.reply({ components: buildSnipeContainer(validList[0], 0, validList.length, message.channel.id) as any, flags: MessageFlags.IsComponentsV2 });

  } else if (command === "afk") {
    const reason = args.join(" ").trim() || "";
    const afkSinceTs = Math.floor(Date.now() / 1000);
    afkUsers.set(userId, { reason, since: Date.now() });
    const afkContainer = new ContainerBuilder().setAccentColor(0xf79cdd);
    afkContainer.addSectionComponents(
      new SectionBuilder()
        .addTextDisplayComponents(
          new TextDisplayBuilder().setContent(
            `**${message.author.username} — AFK**\n-# Since <t:${afkSinceTs}:t>  ·  Send a message to remove your AFK status`
          )
        )
        .setThumbnailAccessory(new ThumbnailBuilder().setURL(message.author.displayAvatarURL({ extension: "png", size: 256 })).setDescription("avatar"))
    );
    afkContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    afkContainer.addTextDisplayComponents(
      new TextDisplayBuilder().setContent(`**Reason:** ${reason || "No reason set"}`)
    );
    void sendLog(message.client, guild.id, `<:general:1482638327243866253> **AFK Set** | ${message.author.tag} — ${reason || "No reason set"}`);
    const afkReply = await message.reply({ components: [afkContainer.toJSON()], flags: MessageFlags.IsComponentsV2, allowedMentions: { parse: [] } });
    setTimeout(() => afkReply.delete().catch(() => {}), 8000);

  } else if (command === "avatar" || command === "av") {
    const targetUser = message.mentions.users.first() ?? message.author;
    const jpgUrl = targetUser.displayAvatarURL({ extension: "jpg", size: 4096 });
    const pngUrl = targetUser.displayAvatarURL({ extension: "png", size: 4096 });
    const avContainer = new ContainerBuilder().setAccentColor(0xf79cdd);
    avContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(`**${targetUser.username}'s Avatar**`));
    avContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    avContainer.addMediaGalleryComponents(
      new MediaGalleryBuilder().addItems(
        new MediaGalleryItemBuilder().setURL(jpgUrl).setDescription(`${targetUser.username}'s avatar`)
      )
    );
    avContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    avContainer.addActionRowComponents(
      new ActionRowBuilder<ButtonBuilder>().addComponents(
        new ButtonBuilder().setLabel("JPG").setStyle(ButtonStyle.Link).setURL(jpgUrl),
        new ButtonBuilder().setLabel("PNG").setStyle(ButtonStyle.Link).setURL(pngUrl),
      )
    );
    await message.reply({ components: [avContainer.toJSON()], flags: MessageFlags.IsComponentsV2 });

  } else if (command === "banner") {
    let targetUser = message.mentions.users.first();
    if (!targetUser && args[0]) {
      targetUser = await message.client.users.fetch(args[0]).catch(() => null) ?? undefined;
    }
    if (!targetUser) targetUser = message.author;
    const fetchedUser = await message.client.users.fetch(targetUser.id, { force: true }).catch(() => null);
    const bannerContainer = new ContainerBuilder().setAccentColor(0xf79cdd);
    if (!fetchedUser?.banner) {
      bannerContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(`**${targetUser.username}** doesn't have a banner set.`));
      await message.reply({ components: [bannerContainer.toJSON()], flags: MessageFlags.IsComponentsV2 }); return;
    }
    const bJpg = fetchedUser.bannerURL({ extension: "jpg", size: 4096 })!;
    const bPng = fetchedUser.bannerURL({ extension: "png", size: 4096 })!;
    bannerContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(`**${targetUser.username}'s Banner**`));
    bannerContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    bannerContainer.addMediaGalleryComponents(
      new MediaGalleryBuilder().addItems(new MediaGalleryItemBuilder().setURL(bJpg).setDescription(`${targetUser.username}'s banner`))
    );
    bannerContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    bannerContainer.addActionRowComponents(
      new ActionRowBuilder<ButtonBuilder>().addComponents(
        new ButtonBuilder().setLabel("JPG").setStyle(ButtonStyle.Link).setURL(bJpg),
        new ButtonBuilder().setLabel("PNG").setStyle(ButtonStyle.Link).setURL(bPng),
      )
    );
    await message.reply({ components: [bannerContainer.toJSON()], flags: MessageFlags.IsComponentsV2 });

  } else if (command === "editsnipe" || command === "esnipe") {
    const editList = editSnipeCache.get(message.channel.id) ?? [];
    if (editList.length === 0) {
      const c = buildInfoContainer("Edit Snipe", ["No recently edited messages found in this channel."]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const es = editList[0];
    const esContainer = new ContainerBuilder().setAccentColor(0xf79cdd);
    esContainer.addSectionComponents(
      new SectionBuilder()
        .addTextDisplayComponents(new TextDisplayBuilder().setContent(
          [`**${es.authorTag}** • \`${es.authorId}\``,
           `-# Edited <t:${Math.floor(es.editedAt / 1000)}:R> · 1/${editList.length} · <t:${Math.floor(es.originalTimestamp / 1000)}:f>`].join("\n")
        ))
        .setThumbnailAccessory(new ThumbnailBuilder().setURL(es.authorAvatar).setDescription("avatar"))
    );
    esContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    esContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      `**Message Content (Before Edit):**\n${es.contentBefore.slice(0, 900) || "*(no text content)*"}`
    ));
    esContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    esContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(`-# Use \`${prefix}editsnipe\` again to see older edits`));
    await message.reply({ components: [esContainer.toJSON()], flags: MessageFlags.IsComponentsV2 });

  } else if (command === "status") {
    let statusTarget = message.mentions.members?.first() ?? null;
    if (!statusTarget && args[0]) {
      statusTarget = await guild.members.fetch(args[0]).catch(() => null);
    }
    if (!statusTarget) statusTarget = message.member as GuildMember;
    const statusUser = statusTarget.user;
    const presence = statusTarget.presence;

    const statusEmoji: Record<string, string> = { online: "🟢", idle: "🌙", dnd: "🔴", offline: "⚫" };
    const statusLabel: Record<string, string> = { online: "Online", idle: "Idle", dnd: "Do Not Disturb", offline: "Offline / Invisible" };
    const rawStatus = presence?.status ?? "offline";
    const currentStatus = `${statusEmoji[rawStatus] ?? "⚫"} ${statusLabel[rawStatus] ?? "Offline"}`;

    const platformParts: string[] = [];
    const cs = presence?.clientStatus;
    if (cs?.desktop) platformParts.push(`🖥️ Desktop (${cs.desktop})`);
    if (cs?.mobile) platformParts.push(`📱 Mobile (${cs.mobile})`);
    if (cs?.web) platformParts.push(`🌐 Browser (${cs.web})`);
    const platformText = platformParts.length > 0 ? platformParts.join("\n") : "—";

    let statusText = `**Status:** ${currentStatus}\n**Platform${platformParts.length > 1 ? "s" : ""}:**\n${platformText}`;

    const customAct = presence?.activities.find(a => a.type === 4);
    if (customAct) {
      const emoji = customAct.emoji ? `${customAct.emoji} ` : "";
      const text = customAct.state ?? "";
      if (emoji || text) statusText += `\n**Custom Status:** ${emoji}${text}`;
    }

    const activities = presence?.activities.filter(a => a.type !== 4) ?? [];
    const activityNames = activities.map(a => {
      if (a.type === 0) return `🎮 Playing **${a.name}**`;
      if (a.type === 1) return `🎥 Streaming **${a.name}**`;
      if (a.type === 2) return `🎵 Listening to **${a.name}**`;
      if (a.type === 3) return `📺 Watching **${a.name}**`;
      if (a.type === 5) return `🏆 Competing in **${a.name}**`;
      return a.name;
    });

    const stContainer = new ContainerBuilder().setAccentColor(0xf79cdd);
    stContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(`**${statusUser.username}'s Status**`));
    stContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    stContainer.addSectionComponents(
      new SectionBuilder()
        .addTextDisplayComponents(new TextDisplayBuilder().setContent(statusText))
        .setThumbnailAccessory(new ThumbnailBuilder().setURL(statusUser.displayAvatarURL({ extension: "png", size: 256 })).setDescription("avatar"))
    );
    if (activityNames.length > 0) {
      stContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
      stContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(`**Activity**\n${activityNames.join("\n")}`));
    }
    await message.reply({ components: [stContainer.toJSON()], flags: MessageFlags.IsComponentsV2 });

  } else if (command === "antinuke" || command === "an") {
    if (!(await checkPerms(message, PermissionFlagsBits.Administrator, "Administrator"))) return;
    const sub = args[0]?.toLowerCase();
    if (sub === "enable" || sub === "on") {
      guildAntiNuke.set(guild.id, true);
      const c = buildSuccessContainer("<:white_lock:1482624941915508759> Anti-Nuke Enabled", [
        `Wisteria will now monitor and quarantine users who perform destructive actions.`,
        ``,
        `**Protected actions:**`,
        `⬝ Mass channel deletes (2+ in 10s)`,
        `⬝ Mass role deletes (2+ in 10s)`,
        `⬝ Mass bans (2+ in 10s)`,
        `⬝ Mass kicks (3+ in 10s)`,
        `⬝ Mass webhook creates (3+ in 10s)`,
        `⬝ Dangerous role assignment (instant)`,
        ``,
        `-# Requires a quarantine role set via \`${prefix}setquarantine @role\``,
      ]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      await sendLog(message.client, guild.id, `<:white_lock:1482624941915508759> **Anti-Nuke ENABLED** | ${message.author.tag}`);
    } else if (sub === "disable" || sub === "off") {
      guildAntiNuke.set(guild.id, false);
      const c = buildInfoContainer("<:white_lock:1482624941915508759> Anti-Nuke Disabled", [
        `Anti-nuke protection has been turned off.`,
        `**Disabled by:** ${message.author.tag}`,
      ]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      await sendLog(message.client, guild.id, `<:white_lock:1482624941915508759> **Anti-Nuke DISABLED** | ${message.author.tag}`);
    } else {
      const enabled = guildAntiNuke.get(guild.id) ?? false;
      const qRoleId = guildQuarantineRoles.get(guild.id);
      const c = buildInfoContainer("<:white_lock:1482624941915508759> Anti-Nuke Status", [
        `**Status:** ${enabled ? "Enabled" : "Disabled"}`,
        `**Quarantine Role:** ${qRoleId ? `<@&${qRoleId}>` : "Not set — run `" + prefix + "setquarantine @role`"}`,
        ``,
        `\`${prefix}antinuke enable\` — Enable anti-nuke`,
        `\`${prefix}antinuke disable\` — Disable anti-nuke`,
      ]);
      await message.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    }
  }
}

async function handleSlashCommand(interaction: ChatInputCommandInteraction): Promise<void> {
  const guild = interaction.guild;
  const member = interaction.member as GuildMember | null;
  const prefix = getPrefix(guild?.id);
  const avatarUrl = interaction.client.user?.displayAvatarURL({ size: 512 }) ?? "";
  const { commandName } = interaction;

  if (commandName === "help") {
    await interaction.reply({ components: buildHelpMenu(prefix, avatarUrl), flags: MessageFlags.IsComponentsV2 });
    const helpReply = await interaction.fetchReply();
    interactiveOwners.set(helpReply.id, interaction.user.id);
    if (guild) await sendLog(interaction.client, guild.id, `<:general:1482638327243866253> **Help** | ${interaction.user.tag} opened the help menu`);

  } else if (commandName === "ping") {
    await interaction.deferReply();
    const latency = Date.now() - interaction.createdTimestamp;
    const c = buildInfoContainer("Pong!", [`**Round-trip:** ${latency}ms`, `**API latency:** ${Math.round(interaction.client.ws.ping)}ms`]);
    await interaction.editReply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 } as never);
    if (guild) await sendLog(interaction.client, guild.id, `<:general:1482638327243866253> **Ping** | ${interaction.user.tag} — ${latency}ms round-trip`);

  } else if (commandName === "info") {
    const up = Math.floor((interaction.client.uptime ?? 0) / 1000);
    const c = buildInfoContainer("Bot Info", [
      `**Name:** ${interaction.client.user?.tag}`,
      `**Owner:** Ayl`,
      `**Library:** discord.js v14`,
      `**Language:** TypeScript (Node.js)`,
      `**Uptime:** ${Math.floor(up / 3600)}h ${Math.floor((up % 3600) / 60)}m ${up % 60}s`,
      `**Servers:** ${interaction.client.guilds.cache.size}`,
      `**Ping:** ${Math.round(interaction.client.ws.ping)}ms`,
      `**Prefix:** \`${prefix}\``,
    ]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:general:1482638327243866253> **Info** | ${interaction.user.tag} checked bot info`);

  } else if (commandName === "setprefix") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageGuild)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Server** to change the prefix."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral });
      return;
    }
    const newPrefix = interaction.options.getString("prefix", true);
    if (newPrefix.length > 5) {
      await interaction.reply({ components: [buildErrorContainer("Invalid Prefix", ["Prefix must be 1–5 characters."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral });
      return;
    }
    if (guild) guildPrefixes.set(guild.id, newPrefix);
    const c = buildSuccessContainer("Prefix Updated", [
      `**New prefix:** \`${newPrefix}\``,
      `Commands now start with \`${newPrefix}\` (e.g. \`${newPrefix}help\`)`,
    ]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_settings:1482624838177914951> **Prefix Changed** | ${interaction.user.tag} set prefix to \`${newPrefix}\``);

  } else if (commandName === "purge") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageMessages)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Messages**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    await handlePurge(interaction, interaction.options.getInteger("amount", true), interaction.user.tag);

  } else if (commandName === "warn") {
    if (!member?.permissions.has(PermissionFlagsBits.ModerateMembers)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Moderate Members**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const target = interaction.options.getMember("user") as GuildMember;
    await handleWarnAction(interaction, target.id, target.user.tag, interaction.options.getString("reason") ?? "No reason provided", interaction.user.tag);

  } else if (commandName === "mute") {
    if (!member?.permissions.has(PermissionFlagsBits.ModerateMembers)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Moderate Members**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const target = interaction.options.getMember("user") as GuildMember;
    const minutes = interaction.options.getInteger("minutes") ?? 10;
    const reason = interaction.options.getString("reason") ?? "No reason provided";
    await target.timeout(minutes * 60000, reason);
    mutedUsers.add(target.id); setTimeout(() => mutedUsers.delete(target.id), minutes * 60000);
    const c = buildSuccessContainer("User Muted", [`**User:** ${target.user.tag}`, `**Duration:** ${minutes} minutes`, `**Reason:** ${reason}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_headstaff:1482624814660452424> **Mute** | ${interaction.user.tag} muted ${target.user.tag} for ${minutes}m — ${reason}`);

  } else if (commandName === "unmute") {
    if (!member?.permissions.has(PermissionFlagsBits.ModerateMembers)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Moderate Members**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const target = interaction.options.getMember("user") as GuildMember;
    await target.timeout(null); mutedUsers.delete(target.id);
    const c = buildSuccessContainer("User Unmuted", [`**User:** ${target.user.tag}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_headstaff:1482624814660452424> **Unmute** | ${interaction.user.tag} unmuted ${target.user.tag}`);

  } else if (commandName === "kick") {
    if (!member?.permissions.has(PermissionFlagsBits.KickMembers)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Kick Members**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const target = interaction.options.getMember("user") as GuildMember;
    const reason = interaction.options.getString("reason") ?? "No reason provided";
    if (!target.kickable) { await interaction.reply({ content: "Cannot kick that user.", ephemeral: true }); return; }
    try { await target.send({ components: [buildErrorContainer("Kicked", [`**Server:** ${guild?.name}`, `**Reason:** ${reason}`]).toJSON()], flags: MessageFlags.IsComponentsV2 }); } catch {}
    await target.kick(reason);
    const c = buildSuccessContainer("User Kicked", [`**User:** ${target.user.tag}`, `**Reason:** ${reason}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_headstaff:1482624814660452424> **Kick** | ${interaction.user.tag} kicked ${target.user.tag} — ${reason}`);

  } else if (commandName === "ban") {
    if (!member?.permissions.has(PermissionFlagsBits.BanMembers)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Ban Members**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const target = interaction.options.getMember("user") as GuildMember;
    const reason = interaction.options.getString("reason") ?? "No reason provided";
    if (!target.bannable) { await interaction.reply({ content: "Cannot ban that user.", ephemeral: true }); return; }
    try { await target.send({ components: [buildErrorContainer("Banned", [`**Server:** ${guild?.name}`, `**Reason:** ${reason}`]).toJSON()], flags: MessageFlags.IsComponentsV2 }); } catch {}
    await target.ban({ reason, deleteMessageSeconds: 86400 });
    const c = buildSuccessContainer("User Banned", [`**User:** ${target.user.tag}`, `**Reason:** ${reason}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_headstaff:1482624814660452424> **Ban** | ${interaction.user.tag} banned ${target.user.tag} — ${reason}`);

  } else if (commandName === "unban") {
    if (!member?.permissions.has(PermissionFlagsBits.BanMembers)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Ban Members**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const userId = interaction.options.getString("userid", true);
    await guild?.members.unban(userId, `Unbanned by ${interaction.user.tag}`);
    const c = buildSuccessContainer("User Unbanned", [`**User ID:** ${userId}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_headstaff:1482624814660452424> **Unban** | ${interaction.user.tag} unbanned ID: ${userId}`);

  } else if (commandName === "setlog") {
    if (!member?.permissions.has(PermissionFlagsBits.Administrator)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Administrator**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const channel = interaction.options.getChannel("channel") as TextChannel;
    if (guild) guildLogChannels.set(guild.id, channel.id);
    const c = buildSuccessContainer("Log Channel Set", [
      `Security logs will be sent to <#${channel.id}>`,
      `**Set by:** ${interaction.user.tag}`,
      `-# All moderation events, auto-mod actions, and security alerts will be logged here.`,
    ]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_settings:1482624838177914951> **Log Channel Configured** | ${interaction.user.tag} set this channel as the security log`);

  } else if (commandName === "lockdown") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageChannels)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Channels**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const ch = interaction.channel as TextChannel;
    await ch.permissionOverwrites.edit(guild!.roles.everyone, { SendMessages: false });
    const c = buildWarnContainer("<:white_lock:1482624941915508759> Channel Locked", [`<#${ch.id}> is now locked.`]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_lock:1482624941915508759> **Lockdown** | ${interaction.user.tag} locked <#${ch.id}>`);

  } else if (commandName === "unlock") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageChannels)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Channels**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const ch = interaction.channel as TextChannel;
    await ch.permissionOverwrites.edit(guild!.roles.everyone, { SendMessages: null });
    const c = buildSuccessContainer("<:white_lock:1482624941915508759> Channel Unlocked", [`<#${ch.id}> has been unlocked.`]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_lock:1482624941915508759> **Unlock** | ${interaction.user.tag} unlocked <#${ch.id}>`);

  } else if (commandName === "raid") {
    if (!member?.permissions.has(PermissionFlagsBits.Administrator)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Administrator**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const current = guildRaidMode.get(guild?.id ?? "") ?? false;
    guildRaidMode.set(guild?.id ?? "", !current);
    if (!current) {
      await guild?.setVerificationLevel(4).catch(() => {});
      const c = buildErrorContainer("Raid Mode ENABLED", ["Verification → **Highest**.", "Use `/raid` again to disable."]);
      await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      if (guild) await sendLog(interaction.client, guild.id, `<:white_headstaff:1482624814660452424> **Raid Mode ENABLED** by ${interaction.user.tag}`);
    } else {
      await guild?.setVerificationLevel(1).catch(() => {});
      const c = buildSuccessContainer("Raid Mode DISABLED", ["Verification restored."]);
      await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
      if (guild) await sendLog(interaction.client, guild.id, `<:white_headstaff:1482624814660452424> **Raid Mode DISABLED** by ${interaction.user.tag}`);
    }

  } else if (commandName === "setquarantine") {
    if (!member?.permissions.has(PermissionFlagsBits.Administrator)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Administrator**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const roleOption = interaction.options.getRole("role", true);
    const role = guild?.roles.cache.get(roleOption.id) ?? await guild?.roles.fetch(roleOption.id).catch(() => null);
    if (!role) { await interaction.reply({ components: [buildErrorContainer("Role Not Found", ["Could not resolve that role."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
    await role.setPermissions(0n, "Set as quarantine role — all permissions removed").catch(() => {});
    guildQuarantineRoles.set(guild!.id, role.id);
    applyQuarantineChannelOverwrites(guild!, role.id).catch(() => {});
    const c = buildSuccessContainer("Quarantine Role Set", [
      `**Role:** <@&${role.id}>`,
      `All permissions have been removed from this role.`,
      `Channel restrictions (no messages, no VC, no reactions) are being applied to all channels.`,
      `Use \`/quarantine @user\` to quarantine members.`,
    ]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_lock:1482624941915508759> **Quarantine Role Set** | ${interaction.user.tag} set <@&${role.id}> as quarantine role — channel restrictions applied`);

  } else if (commandName === "quarantine") {
    if (!member?.permissions.has(PermissionFlagsBits.ModerateMembers)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Moderate Members**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const roleId = guildQuarantineRoles.get(guild?.id ?? "");
    if (!roleId) {
      await interaction.reply({ components: [buildErrorContainer("No Quarantine Role", ["Set one first with `/setquarantine @role`"]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const targetUser = interaction.options.getUser("user", true);
    const target = await guild?.members.fetch(targetUser.id).catch(() => null);
    if (!target) { await interaction.reply({ content: "Could not find that member.", ephemeral: true }); return; }
    const reason = interaction.options.getString("reason") ?? "No reason provided";
    const prevRoles = target.roles.cache.filter(r => r.id !== guild!.id && r.id !== roleId).map(r => r.id);
    quarantinedUsers.set(`${target.id}-${guild!.id}`, prevRoles);
    await target.roles.set([roleId], `Quarantined by ${interaction.user.tag}: ${reason}`);
    trackQuarantineSoftban(guild!.id, target.id);
    softbanQuarantinedUser(guild!, target.id, `Quarantined by ${interaction.user.tag}: ${reason}`).catch(() => {});
    const c = buildWarnContainer("User Quarantined", [
      `**User:** ${target.user.tag}`,
      `**Reason:** ${reason}`,
      `**By:** ${interaction.user.tag}`,
      `All roles removed, quarantine role assigned, and softbanned (messages purged).`,
      `If they rejoin, the quarantine role will be automatically reapplied.`,
    ]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_lock:1482624941915508759> **Quarantine** | ${interaction.user.tag} quarantined & softbanned ${target.user.tag} — ${reason} · Will be re-quarantined on rejoin`);

  } else if (commandName === "unquarantine") {
    if (!member?.permissions.has(PermissionFlagsBits.ModerateMembers)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Moderate Members**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const targetUser = interaction.options.getUser("user", true);
    const target = await guild?.members.fetch(targetUser.id).catch(() => null);
    if (!target) { await interaction.reply({ content: "Could not find that member.", ephemeral: true }); return; }
    const key = `${target.id}-${guild!.id}`;
    const prevRoles = quarantinedUsers.get(key) ?? [];
    quarantinedUsers.delete(key);
    guildSoftbannedQuarantined.get(guild!.id)?.delete(target.id);
    const rolesToRestore = prevRoles.filter(id => guild!.roles.cache.has(id));
    await target.roles.set(rolesToRestore, `Unquarantined by ${interaction.user.tag}`);
    const c = buildSuccessContainer("User Unquarantined", [
      `**User:** ${target.user.tag}`,
      `**By:** ${interaction.user.tag}`,
      `Previous roles restored. Rejoin tracking removed.`,
    ]);
    await interaction.reply({ components: [c.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_lock:1482624941915508759> **Unquarantine** | ${interaction.user.tag} unquarantined ${target.user.tag}`);

  } else if (commandName === "snipe") {
    const channelId = interaction.channelId;
    const list = snipeCache.get(channelId);
    const validList = list?.filter(s => Date.now() - s.deletedAt < SNIPE_TTL_MS) ?? [];
    if (validList.length === 0) {
      await interaction.reply({ components: [buildInfoContainer("Snipe", ["No recently deleted messages in this channel."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await interaction.reply({ components: buildSnipeContainer(validList[0], 0, validList.length, channelId) as any, flags: MessageFlags.IsComponentsV2 });

  } else if (commandName === "afk") {
    const reason = interaction.options.getString("reason") ?? "";
    const afkSlashTs = Math.floor(Date.now() / 1000);
    afkUsers.set(interaction.user.id, { reason, since: Date.now() });
    const afkC = new ContainerBuilder().setAccentColor(0xf79cdd);
    afkC.addSectionComponents(
      new SectionBuilder()
        .addTextDisplayComponents(
          new TextDisplayBuilder().setContent(
            `**${interaction.user.username} — AFK**\n-# Since <t:${afkSlashTs}:t>  ·  Send a message to remove your AFK status`
          )
        )
        .setThumbnailAccessory(new ThumbnailBuilder().setURL(interaction.user.displayAvatarURL({ extension: "png", size: 256 })).setDescription("avatar"))
    );
    afkC.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    afkC.addTextDisplayComponents(
      new TextDisplayBuilder().setContent(`**Reason:** ${reason || "No reason set"}`)
    );
    if (guild) void sendLog(interaction.client, guild.id, `<:general:1482638327243866253> **AFK Set** | ${interaction.user.tag} — ${reason || "No reason set"}`);
    await interaction.reply({ components: [afkC.toJSON()], flags: MessageFlags.IsComponentsV2, allowedMentions: { parse: [] } } as never);

  } else if (commandName === "softban") {
    if (!member?.permissions.has(PermissionFlagsBits.BanMembers)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Ban Members**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const sbTarget = interaction.options.getMember("user") as GuildMember | null;
    const sbUser = sbTarget?.user ?? interaction.options.getUser("user");
    if (!sbUser) { await interaction.reply({ content: "Could not find that user.", ephemeral: true }); return; }
    if (sbTarget && !sbTarget.bannable) { await interaction.reply({ components: [buildErrorContainer("Cannot Softban", ["I cannot softban this user."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
    const sbReason = interaction.options.getString("reason") ?? "No reason provided";
    await guild?.members.ban(sbUser, { deleteMessageSeconds: 86400, reason: `[SOFTBAN] ${sbReason}` });
    await guild?.members.unban(sbUser, "Softban — auto unban");
    const cSb = buildSuccessContainer("User Softbanned", [`**User:** ${sbUser.tag}`, `**Reason:** ${sbReason}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [cSb.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_headstaff:1482624814660452424> **Softban** | ${interaction.user.tag} softbanned ${sbUser.tag} — ${sbReason}`);

  } else if (commandName === "tempban") {
    if (!member?.permissions.has(PermissionFlagsBits.BanMembers)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Ban Members**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const tbTarget = interaction.options.getMember("user") as GuildMember | null;
    const tbUser = tbTarget?.user ?? interaction.options.getUser("user");
    if (!tbUser) { await interaction.reply({ content: "Could not find that user.", ephemeral: true }); return; }
    const tbMins = interaction.options.getInteger("minutes", true);
    const tbMs = tbMins * 60000;
    const tbReason = interaction.options.getString("reason") ?? "No reason provided";
    await guild?.members.ban(tbUser, { deleteMessageSeconds: 86400, reason: `[TEMPBAN ${tbMins}m] ${tbReason}` });
    setTimeout(async () => { try { await guild?.members.unban(tbUser, "Tempban expired"); } catch {} }, tbMs);
    const cTb = buildSuccessContainer("User Temporarily Banned", [`**User:** ${tbUser.tag}`, `**Duration:** ${tbMins} minutes`, `**Reason:** ${tbReason}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [cTb.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_headstaff:1482624814660452424> **Tempban** | ${interaction.user.tag} tempbanned ${tbUser.tag} for ${tbMins}m — ${tbReason}`);

  } else if (commandName === "temprole") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageRoles)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Roles**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const trTarget = await guild?.members.fetch(interaction.options.getUser("user", true).id).catch(() => null);
    if (!trTarget) { await interaction.reply({ content: "Could not find that member.", ephemeral: true }); return; }
    const trRoleOpt = interaction.options.getRole("role", true);
    const trRole = guild?.roles.cache.get(trRoleOpt.id);
    if (!trRole) { await interaction.reply({ content: "Could not find that role.", ephemeral: true }); return; }
    const trMins = interaction.options.getInteger("minutes", true);
    const trMs = trMins * 60000;
    await trTarget.roles.add(trRole, `[TEMPROLE ${trMins}m] by ${interaction.user.tag}`);
    setTimeout(async () => { try { const m2 = await guild?.members.fetch(trTarget.id).catch(() => null); if (m2?.roles.cache.has(trRole.id)) await m2.roles.remove(trRole, "Temp role expired"); } catch {} }, trMs);
    const cTr = buildSuccessContainer("Temporary Role Added", [`**User:** ${trTarget.user.tag}`, `**Role:** ${trRole.name}`, `**Duration:** ${trMins} minutes`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [cTr.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:roles:1482624970109616170> **Temprole** | ${interaction.user.tag} gave ${trRole.name} to ${trTarget.user.tag} for ${trMins}m`);

  } else if (commandName === "serverinfo") {
    if (!guild) { await interaction.reply({ content: "This command can only be used in a server.", ephemeral: true }); return; }
    await interaction.deferReply();
    const owner = await guild.fetchOwner().catch(() => null);
    const createdAt = Math.floor(guild.createdTimestamp / 1000);
    const verificationLevels = ["None", "Low", "Medium", "High", "Highest"];
    const boostTier = guild.premiumTier;
    const boostCount = guild.premiumSubscriptionCount ?? 0;
    const totalChannels = guild.channels.cache.size;
    const textChannels = guild.channels.cache.filter(c => c.type === 0).size;
    const voiceChannels = guild.channels.cache.filter(c => c.type === 2).size;
    const categoryChannels = guild.channels.cache.filter(c => c.type === 4).size;
    const totalRoles = guild.roles.cache.size - 1;
    const totalEmojis = guild.emojis.cache.size;
    const totalStickers = guild.stickers.cache.size;
    const allMembers = await guild.members.fetch();
    const botCount = allMembers.filter(m => m.user.bot).size;
    const humanCount = allMembers.filter(m => !m.user.bot).size;
    const memberCount = botCount + humanCount;
    const siBannerUrl = guild.bannerURL({ size: 4096, extension: "png" });
    const siC = new ContainerBuilder().setAccentColor(0xf79cdd);
    siC.addTextDisplayComponents(new TextDisplayBuilder().setContent(`## <:server_info:1482666926898417708> ${guild.name}`));
    siC.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    siC.addTextDisplayComponents(new TextDisplayBuilder().setContent([
      `**Owner:** ${owner ? owner.user.tag : "Unknown"} (<@${guild.ownerId}>)`,
      `**Server ID:** \`${guild.id}\``,
      `**Created:** <t:${createdAt}:D> (<t:${createdAt}:R>)`,
      `**Verification:** ${verificationLevels[guild.verificationLevel] ?? "Unknown"}`,
      ``,
      `**<:members:1482669485558333573> Members:** ${memberCount} total (${humanCount} humans, ${botCount} bots)`,
      `**<:chat_white:1482669519255109753> Channels:** ${totalChannels} total (${textChannels} text, ${voiceChannels} voice, ${categoryChannels} categories)`,
      `**<:roles:1482624970109616170> Roles:** ${totalRoles}`,
      ``,
      `**<:emoji_19:1482672304029962291> Emojis:** ${totalEmojis} | **<:white_sticker:1482670595505127454> Stickers:** ${totalStickers}`,
      ``,
      `**<:white_booster:1482667414670934050> Boost Tier:** ${boostTier} (${boostCount} boosts)`,
    ].join("\n")));
    siC.addTextDisplayComponents(new TextDisplayBuilder().setContent(
      guild.vanityURLCode ? `**<:link:1482646144742854777> Vanity URL:** discord.gg/${guild.vanityURLCode}` : `**<:link:1482646144742854777> Vanity URL:** Not set`
    ));
    if (siBannerUrl) {
      siC.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
      siC.addMediaGalleryComponents(new MediaGalleryBuilder().addItems(new MediaGalleryItemBuilder().setURL(siBannerUrl).setDescription(`${guild.name} banner`)));
    }
    await interaction.editReply({ components: [siC.toJSON()], flags: MessageFlags.IsComponentsV2 } as never);
    await sendLog(interaction.client, guild.id, `<:general:1482638327243866253> **Server Info** | ${interaction.user.tag} checked server info`);

  } else if (commandName === "servericon") {
    if (!guild) { await interaction.reply({ content: "This command can only be used in a server.", ephemeral: true }); return; }
    const iconUrl = guild.iconURL({ size: 4096, extension: "png" });
    if (!iconUrl) { await interaction.reply({ components: [buildWarnContainer("<:warning_white:1482646838472343755> No Server Icon", ["This server does not have an icon set."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
    const siconC = new ContainerBuilder().setAccentColor(0xf79cdd);
    siconC.addTextDisplayComponents(new TextDisplayBuilder().setContent(`## ${guild.name} — Server Icon`));
    siconC.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    siconC.addMediaGalleryComponents(new MediaGalleryBuilder().addItems(new MediaGalleryItemBuilder().setURL(iconUrl).setDescription(`${guild.name} icon`)));
    siconC.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
    siconC.addTextDisplayComponents(new TextDisplayBuilder().setContent(`[Open full size](${iconUrl})`));
    await interaction.reply({ components: [siconC.toJSON()], flags: MessageFlags.IsComponentsV2 });

  } else if (commandName === "block") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageChannels)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Channels**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const blTarget = await guild?.members.fetch(interaction.options.getUser("user", true).id).catch(() => null);
    if (!blTarget) { await interaction.reply({ content: "Could not find that member.", ephemeral: true }); return; }
    const blReason = interaction.options.getString("reason") ?? "No reason provided";
    const blCh = interaction.channel as TextChannel;
    await blCh.permissionOverwrites.create(blTarget, { SendMessages: false }, { reason: blReason } as never);
    const cBl = buildWarnContainer("User Blocked", [`**User:** ${blTarget.user.tag}`, `**Channel:** <#${blCh.id}>`, `**Reason:** ${blReason}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [cBl.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_headstaff:1482624814660452424> **Block** | ${interaction.user.tag} blocked ${blTarget.user.tag} in <#${blCh.id}>`);

  } else if (commandName === "unblock") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageChannels)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Channels**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const ubTarget = await guild?.members.fetch(interaction.options.getUser("user", true).id).catch(() => null);
    if (!ubTarget) { await interaction.reply({ content: "Could not find that member.", ephemeral: true }); return; }
    const ubCh = interaction.channel as TextChannel;
    await ubCh.permissionOverwrites.delete(ubTarget);
    const cUb = buildSuccessContainer("User Unblocked", [`**User:** ${ubTarget.user.tag}`, `**Channel:** <#${ubCh.id}>`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [cUb.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_lock:1482624941915508759> **Unblock** | ${interaction.user.tag} unblocked ${ubTarget.user.tag} in <#${ubCh.id}>`);

  } else if (commandName === "rolegive") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageRoles)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Roles**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const rgTarget = await guild?.members.fetch(interaction.options.getUser("user", true).id).catch(() => null);
    if (!rgTarget) { await interaction.reply({ content: "Could not find that member.", ephemeral: true }); return; }
    const rgRoleOpt = interaction.options.getRole("role", true);
    const rgRole = guild?.roles.cache.get(rgRoleOpt.id);
    if (!rgRole) { await interaction.reply({ content: "Could not find that role.", ephemeral: true }); return; }
    if (rgTarget.roles.cache.has(rgRole.id)) { await interaction.reply({ components: [buildWarnContainer("<:warning_white:1482646838472343755> Already Assigned", ["User already has this role."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
    await rgTarget.roles.add(rgRole, `[ROLEGIVE] by ${interaction.user.tag}`);
    const cRg = buildSuccessContainer("Role Given", [`**User:** ${rgTarget.user.tag}`, `**Role:** ${rgRole.name}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [cRg.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:roles:1482624970109616170> **Role Given** | ${interaction.user.tag} gave ${rgRole.name} to ${rgTarget.user.tag}`);

  } else if (commandName === "roleremove") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageRoles)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Roles**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const rrTarget = await guild?.members.fetch(interaction.options.getUser("user", true).id).catch(() => null);
    if (!rrTarget) { await interaction.reply({ content: "Could not find that member.", ephemeral: true }); return; }
    const rrRoleOpt = interaction.options.getRole("role", true);
    const rrRole = guild?.roles.cache.get(rrRoleOpt.id);
    if (!rrRole) { await interaction.reply({ content: "Could not find that role.", ephemeral: true }); return; }
    if (!rrTarget.roles.cache.has(rrRole.id)) { await interaction.reply({ components: [buildWarnContainer("<:warning_white:1482646838472343755> Role Not Found", ["User does not have this role."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
    await rrTarget.roles.remove(rrRole, `[ROLEREMOVE] by ${interaction.user.tag}`);
    const cRr = buildSuccessContainer("Role Removed", [`**User:** ${rrTarget.user.tag}`, `**Role:** ${rrRole.name}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [cRr.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:roles:1482624970109616170> **Role Removed** | ${interaction.user.tag} removed ${rrRole.name} from ${rrTarget.user.tag}`);

  } else if (commandName === "slowmode") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageChannels)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Channels**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const smSecs = interaction.options.getInteger("seconds", true);
    const smCh = interaction.channel as TextChannel;
    await smCh.setRateLimitPerUser(smSecs);
    const cSm = buildSuccessContainer(smSecs === 0 ? "Slowmode Disabled" : "Slowmode Enabled", [`**Channel:** <#${smCh.id}>`, `**Duration:** ${smSecs === 0 ? "Off" : `${smSecs}s`}`, `**By:** ${interaction.user.tag}`]);
    await interaction.reply({ components: [cSm.toJSON()], flags: MessageFlags.IsComponentsV2 });
    if (guild) await sendLog(interaction.client, guild.id, `<:white_settings:1482624838177914951> **Slowmode** | ${interaction.user.tag} set ${smSecs}s in <#${smCh.id}>`);

  } else if (commandName === "filter") {
    if (!member?.permissions.has(PermissionFlagsBits.ManageGuild)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Manage Server**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const fSub = interaction.options.getString("action", true);
    const fWord = interaction.options.getString("word")?.toLowerCase();
    const guildId = guild?.id ?? "";
    if (fSub === "add") {
      if (!fWord) { await interaction.reply({ components: [buildErrorContainer("Missing Word", ["Provide a word to add."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
      const existing = guildCustomBadWords.get(guildId) ?? [];
      if (existing.includes(fWord) || BAD_WORDS.includes(fWord)) { await interaction.reply({ components: [buildWarnContainer("<:warning_white:1482646838472343755> Already Filtered", [`\`${fWord}\` is already in the filter.`]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
      guildCustomBadWords.set(guildId, [...existing, fWord]);
      await interaction.reply({ components: [buildSuccessContainer("Word Added", [`\`${fWord}\` will now be auto-deleted.`]).toJSON()], flags: MessageFlags.IsComponentsV2 });
      if (guild) await sendLog(interaction.client, guild.id, `<:filters:1482624862450090006> **Filter Add** | ${interaction.user.tag} added \`${fWord}\``);
    } else if (fSub === "remove") {
      if (!fWord) { await interaction.reply({ components: [buildErrorContainer("Missing Word", ["Provide a word to remove."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
      const existing = guildCustomBadWords.get(guildId) ?? [];
      if (!existing.includes(fWord)) { await interaction.reply({ components: [buildWarnContainer("<:warning_white:1482646838472343755> Not in Filter", [`\`${fWord}\` is not in your custom filter.`]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
      guildCustomBadWords.set(guildId, existing.filter(w => w !== fWord));
      await interaction.reply({ components: [buildSuccessContainer("Word Removed", [`\`${fWord}\` removed from filter.`]).toJSON()], flags: MessageFlags.IsComponentsV2 });
      if (guild) await sendLog(interaction.client, guild.id, `<:filters:1482624862450090006> **Filter Remove** | ${interaction.user.tag} removed \`${fWord}\``);
    } else {
      const custom = guildCustomBadWords.get(guildId) ?? [];
      const cF = buildInfoContainer("Word Filter", [
        `**Filtered words (${custom.length}):** ${custom.length > 0 ? custom.map(w => `\`${w}\``).join(", ") : "None"}`,
      ]);
      await interaction.reply({ components: [cF.toJSON()], flags: MessageFlags.IsComponentsV2 });
    }

  } else if (commandName === "whitelist") {
    if (!member?.permissions.has(PermissionFlagsBits.Administrator)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Administrator**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    const wlTargetUser = interaction.options.getUser("user", true);
    const wlGuildId = guild?.id ?? "";
    if (!guildWhitelist.has(wlGuildId)) guildWhitelist.set(wlGuildId, new Map());
    const wlCurrentTypes = guildWhitelist.get(wlGuildId)!.get(wlTargetUser.id) ?? new Set<WLType>();
    const panel = buildWhitelistInteractive(wlTargetUser.id, wlTargetUser.tag, wlCurrentTypes);
    const wlReply = await interaction.reply({ components: panel, flags: MessageFlags.IsComponentsV2 } as never);
    const wlMsg = await interaction.fetchReply();
    interactiveOwners.set(wlMsg.id, interaction.user.id);

  } else if (commandName === "setupautomod") {
    if (!member?.permissions.has(PermissionFlagsBits.Administrator)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Administrator**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    if (!guild) return;
    await interaction.deferReply();
    try {
      const existingRules = await guild.autoModerationRules.fetch();
      const customWords = guildCustomBadWords.get(guild.id) ?? [];
      const allWords = [...BAD_WORDS, ...customWords].filter(w => w.length >= 1 && w.length <= 60).slice(0, 1000);
      const kwExisting = existingRules.find(r => r.name === "Wisteria — Keyword Filter");
      if (kwExisting) { await kwExisting.edit({ triggerMetadata: { keywordFilter: allWords } }); }
      else {
        await guild.autoModerationRules.create({
          name: "Wisteria — Keyword Filter", eventType: AutoModerationRuleEventType.MessageSend,
          triggerType: AutoModerationRuleTriggerType.Keyword, triggerMetadata: { keywordFilter: allWords },
          actions: [{ type: AutoModerationActionType.BlockMessage, metadata: { customMessage: "Message blocked by Wisteria Security Bot" } }], enabled: true,
        });
      }
      const mentionExistingByName = existingRules.find(r => r.name === "Wisteria — Mention Spam");
      const mentionExistingByType = existingRules.find(r => r.triggerType === AutoModerationRuleTriggerType.MentionSpam);
      const mentionExisting = mentionExistingByName ?? mentionExistingByType;
      if (mentionExisting) {
        await mentionExisting.edit({
          name: "Wisteria — Mention Spam",
          triggerMetadata: { mentionTotalLimit: MAX_MENTIONS, mentionRaidProtectionEnabled: true },
          actions: [{ type: AutoModerationActionType.BlockMessage, metadata: { customMessage: "Too many mentions — blocked by Wisteria Security Bot" } }],
          enabled: true,
        }).catch(() => {});
      } else {
        await guild.autoModerationRules.create({
          name: "Wisteria — Mention Spam", eventType: AutoModerationRuleEventType.MessageSend,
          triggerType: AutoModerationRuleTriggerType.MentionSpam,
          triggerMetadata: { mentionTotalLimit: MAX_MENTIONS, mentionRaidProtectionEnabled: true },
          actions: [{ type: AutoModerationActionType.BlockMessage, metadata: { customMessage: "Too many mentions — blocked by Wisteria Security Bot" } }], enabled: true,
        });
      }
      await guild.setExplicitContentFilter(EXPLICIT_CONTENT_FILTER_DISABLED, "Wisteria NSFW protection").catch(() => {});
      const amSlashContainer = new ContainerBuilder().setAccentColor(0xf79cdd);
      amSlashContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(
        `## <:white_settings:1482624838177914951> AutoMod Configured\n-# All rules are now active and enforcing in this server.`
      ));
      amSlashContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
      amSlashContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(
        [
          `**Keyword Filter** — ${allWords.length} words monitored`,
          `**Mention Spam** — blocks ${MAX_MENTIONS}+ mentions per message`,
          `**NSFW Scanner** — bot-level control, Clyde filter disabled`,
        ].join("\n")
      ));
      amSlashContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
      amSlashContainer.addTextDisplayComponents(new TextDisplayBuilder().setContent(
        `-# These rules are now active via Wisteria Security.`
      ));
      await interaction.editReply({ components: [amSlashContainer.toJSON()], flags: MessageFlags.IsComponentsV2 } as never);
      if (guild) await sendLog(interaction.client, guild.id, `<:white_settings:1482624838177914951> **AutoMod Setup** | ${interaction.user.tag} configured AutoMod`);
    } catch (err) {
      await interaction.editReply({ components: [buildErrorContainer("AutoMod Setup Failed", [`Error: ${(err as Error).message}`]).toJSON()], flags: MessageFlags.IsComponentsV2 } as never);
    }

  } else if (commandName === "vanity") {
    if (!member?.permissions.has(PermissionFlagsBits.Administrator)) {
      await interaction.reply({ components: [buildErrorContainer("No Permission", ["You need **Administrator**."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return;
    }
    if (!guild) return;
    const vSub = interaction.options.getString("action", true);
    if (vSub === "enable") {
      if (!guildQuarantineRoles.get(guild.id)) { await interaction.reply({ components: [buildWarnContainer("<:warning_white:1482646838472343755> No Quarantine Role", ["Set one first with `/setquarantine @role`"]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
      const vanityCode = guild.vanityURLCode;
      if (!vanityCode) { await interaction.reply({ components: [buildWarnContainer("<:warning_white:1482646838472343755> No Vanity URL", ["This server does not have a vanity URL."]).toJSON()], flags: MessageFlags.IsComponentsV2 | MessageFlags.Ephemeral }); return; }
      guildVanityProtection.set(guild.id, true); guildVanityCode.set(guild.id, vanityCode);
      const cVe = buildSuccessContainer("<:link:1482646144742854777> Vanity Protection Enabled", [`**URL:** discord.gg/${vanityCode}`, `Unauthorized changes will auto-quarantine the user.`, `**By:** ${interaction.user.tag}`]);
      await interaction.reply({ components: [cVe.toJSON()], flags: MessageFlags.IsComponentsV2 });
      await sendLog(interaction.client, guild.id, `<:white_lock:1482624941915508759> **Vanity Protection ENABLED** | ${interaction.user.tag} | discord.gg/${vanityCode}`);
    } else if (vSub === "disable") {
      guildVanityProtection.set(guild.id, false);
      const cVd = buildInfoContainer("<:link:1482646144742854777> Vanity Protection Disabled", [`Monitoring paused. **By:** ${interaction.user.tag}`]);
      await interaction.reply({ components: [cVd.toJSON()], flags: MessageFlags.IsComponentsV2 });
      await sendLog(interaction.client, guild.id, `<:white_lock:1482624941915508759> **Vanity Protection DISABLED** | ${interaction.user.tag}`);
    } else {
      const isEnabled = guildVanityProtection.get(guild.id) ?? false;
      const protectedCode = guildVanityCode.get(guild.id);
      const cVs = buildInfoContainer("<:link:1482646144742854777> Vanity Protection", [
        `**Status:** ${isEnabled ? "Enabled" : "Disabled"}`,
        protectedCode ? `**Protected URL:** discord.gg/${protectedCode}` : `**Protected URL:** Not set`,
      ]);
      await interaction.reply({ components: [cVs.toJSON()], flags: MessageFlags.IsComponentsV2 });
    }
  }
}

async function handleSelectMenu(interaction: StringSelectMenuInteraction): Promise<void> {
  if (!interaction.guildId) return;

  if (interaction.customId.startsWith("wl_menu:")) {
    const targetId = interaction.customId.split(":")[1];
    if (!interaction.memberPermissions?.has(PermissionFlagsBits.Administrator)) {
      await interaction.reply({ content: "You need **Administrator** permission to manage the whitelist.", ephemeral: true }); return;
    }
    const guildId = interaction.guildId;
    if (!guildWhitelist.has(guildId)) guildWhitelist.set(guildId, new Map());
    const selected = interaction.values;
    let types: Set<WLType>;
    if (selected.includes("all")) {
      types = new Set(WL_TYPES);
    } else {
      types = new Set(selected.filter(v => (WL_TYPES as readonly string[]).includes(v)) as WLType[]);
    }
    if (types.size === 0) {
      guildWhitelist.get(guildId)!.delete(targetId);
    } else {
      guildWhitelist.get(guildId)!.set(targetId, types);
    }
    const targetTag = await interaction.client.users.fetch(targetId).then(u => u.tag).catch(() => targetId);
    const activeLabels = [...types].map(t => WL_LABELS[t]);
    const updatedPanel = buildWhitelistInteractive(targetId, targetTag, types);
    await interaction.update({ components: updatedPanel, flags: MessageFlags.IsComponentsV2 });
    await sendLog(interaction.client, guildId, `<:Whitelist:1482625770068119735> **Whitelist Update** | ${interaction.user.tag} updated whitelist for ${targetTag}: ${activeLabels.length > 0 ? activeLabels.join(", ") : "all removed"}`);
    return;
  }

  if (interaction.customId !== "help_category") return;
  const ownerId = interactiveOwners.get(interaction.message.id);
  if (ownerId && ownerId !== interaction.user.id) {
    const prefix = getPrefix(interaction.guild?.id);
    await interaction.reply({ content: `This isn't your Help menu, use \`${prefix}help\` to get started.`, ephemeral: true });
    return;
  }
  const category = interaction.values[0] ?? "moderation";
  const prefix = getPrefix(interaction.guild?.id);
  const avatarUrl = interaction.client.user?.displayAvatarURL({ size: 512 }) ?? "";
  if (category === "back") {
    await interaction.update({ components: buildHelpMenu(prefix, avatarUrl), flags: MessageFlags.IsComponentsV2 });
  } else {
    await interaction.update({ components: buildCategoryHelp(category, prefix, avatarUrl), flags: MessageFlags.IsComponentsV2 });
  }
}

function getViolations(guildId: string, userId: string, type: ViolationType): number {
  const key = `${guildId}:${userId}`;
  return userViolations.get(key)?.get(type) ?? 0;
}

function incrementViolation(guildId: string, userId: string, type: ViolationType): number {
  const key = `${guildId}:${userId}`;
  if (!userViolations.has(key)) userViolations.set(key, new Map());
  const m = userViolations.get(key)!;
  const next = (m.get(type) ?? 0) + 1;
  m.set(type, next);
  return next;
}


async function applyViolationTimeout(member: GuildMember, message: Message, type: ViolationType, count: number): Promise<void> {
  if (count < VIOLATION_LIMIT) return;
  if (mutedUsers.has(member.id)) return;
  try {
    await member.timeout(VIOLATION_TIMEOUT_MS, `Auto-mod: ${type} — ${count} violations`);
    mutedUsers.add(member.id);
    setTimeout(() => mutedUsers.delete(member.id), VIOLATION_TIMEOUT_MS);
    const reply = await message.channel.send({
      components: [buildErrorContainer("⏱️ Timeout Issued", [`${message.author} has been timed out for **5 minutes** due to repeated **${type}** violations.`]).toJSON()],
      flags: MessageFlags.IsComponentsV2,
    });
    setTimeout(() => reply.delete().catch(() => {}), 8000);
    void sendLog(message.client, message.guild!.id, `<:white_headstaff:1482624814660452424> **5-Min Timeout** | ${message.author.tag} — repeated ${type} violations`);
  } catch {}
}

async function applyNsfwStrike(message: Message, contentType: "text" | "image" | "video"): Promise<void> {
  const guildId = message.guild!.id;
  const userId = message.author.id;
  if (hasWL(guildId, userId, "nsfw")) return;
  const key = `${guildId}:${userId}`;
  const strikes = (nsfwViolations.get(key) ?? 0) + 1;
  nsfwViolations.set(key, strikes);

  const typeLabel = contentType === "text" ? "text message" : `${contentType} content`;
  console.log(`[NSFW] Discord API flagged ${contentType} from ${message.author.tag} — strike ${strikes}/${NSFW_SOFTBAN_LIMIT}`);

  void sendLog(
    message.client,
    guildId,
    `<:white_dustbin:1482626410269905069> **NSFW Detected** | ${message.author.tag} (<@${userId}>) in <#${message.channel.id}>\n↳ Strike **${strikes}/${NSFW_SOFTBAN_LIMIT}** | Type: **${contentType}** | Flagged by Discord API`,
  );

  if (strikes >= NSFW_SOFTBAN_LIMIT) {
    try {
      const softbanMsg = await message.channel.send({
        content: [
          `<@${userId}>`,
          ``,
          `**NSFW — Softbanned**`,
          `Your message was removed and you have been **softbanned** from this server for repeatedly posting explicit/NSFW content.`,
          `-# Strike **${strikes}/${NSFW_SOFTBAN_LIMIT}** reached · Powered by Wisteria Security · Detected by Discord API`,
        ].join("\n"),
        allowedMentions: { users: [userId] },
      });
      setTimeout(() => softbanMsg.delete().catch(() => {}), 10_000);
    } catch (err) { console.error("[NSFW] Failed to send softban notice:", err); }
    try {
      await message.guild!.members.ban(userId, { deleteMessageSeconds: 604800, reason: `Auto-mod: NSFW (${strikes} strikes)` });
      await message.guild!.members.unban(userId, "Auto-mod: NSFW softban — messages cleared");
    } catch (err) { console.error("[NSFW] Softban failed:", err); }
    void sendLog(
      message.client,
      guildId,
      `<:white_headstaff:1482624814660452424> **NSFW Softban Executed** | ${message.author.tag} softbanned after **${strikes}** strikes`,
    );
  } else {
    const strikeLabel = strikes === 1 ? "1st" : strikes === 2 ? "2nd" : `${strikes}th`;
    const isFinal = strikes === NSFW_SOFTBAN_LIMIT - 1;
    try {
      const warnMsg = await message.channel.send({
        content: [
          `<@${userId}>`,
          ``,
          isFinal ? `**NSFW — Final Warning <:warning_white:1482646838472343755>**` : `**NSFW Content Detected**`,
          `Your message was removed for containing **explicit or NSFW ${typeLabel}**.`,
          `This is your **${strikeLabel} warning** (strike **${strikes}/${NSFW_SOFTBAN_LIMIT}**).`,
          isFinal
            ? `<:warning_white:1482646838472343755> **Your next offense will result in a permanent softban from this server.**`
            : `Further violations will result in escalating punishment up to a softban.`,
          `-# Powered by Wisteria Security · Detected by Discord API`,
        ].join("\n"),
        allowedMentions: { users: [userId] },
      });
      setTimeout(() => warnMsg.delete().catch(() => {}), 10_000);
    } catch (err) { console.error("[NSFW] Failed to send warning:", err); }
  }
}

async function autoModCheck(message: Message): Promise<boolean> {
  if (!message.guild || !message.member) return false;
  const member = message.member as GuildMember;
  if (member.permissions.has(PermissionFlagsBits.Administrator)) return false;
  if (member.permissions.has(PermissionFlagsBits.ManageMessages)) return false;

  const guildId = message.guild.id;
  const userId = message.author.id;
  const content = message.content;

  if (!hasWL(guildId, userId, "advertising") && INVITE_REGEX.test(content)) {
    void message.delete().catch(() => {});
    const reply = await message.channel.send({ components: [buildErrorContainer("Invite Blocked", [`${message.author}, Discord invites are not allowed.`]).toJSON()], flags: MessageFlags.IsComponentsV2 });
    setTimeout(() => reply.delete().catch(() => {}), 5000);
    void sendLog(message.client, guildId, `<:filters:1482624862450090006> **Invite Filter** | ${message.author.tag} in <#${message.channel.id}>`);
    return true;
  }

  if (!hasWL(guildId, userId, "advertising") && LINK_REGEX.test(content)) {
    const link = content.match(LINK_REGEX)?.[0] ?? "";
    if (!ALLOWED_LINKS.some((a) => link.includes(a))) {
      void message.delete().catch(() => {});
      const count = incrementViolation(guildId, userId, "link");
      const reply = await message.channel.send({ components: [buildWarnContainer("<:link:1482646144742854777> Link Removed", [`${message.author}, external links are not permitted. (**${count}/${VIOLATION_LIMIT}** violations)`]).toJSON()], flags: MessageFlags.IsComponentsV2 });
      setTimeout(() => reply.delete().catch(() => {}), 5000);
      void sendLog(message.client, guildId, `<:filters:1482624862450090006> **Link Filter** | ${message.author.tag} in <#${message.channel.id}> (violation ${count})`);
      await applyViolationTimeout(member, message, "link", count);
      return true;
    }
  }

  const allFilteredWords = [...BAD_WORDS, ...(guildCustomBadWords.get(guildId) ?? [])];
  if (!hasWL(guildId, userId, "spam") && allFilteredWords.some((w) => content.toLowerCase().includes(w.toLowerCase()))) {
    void message.delete().catch(() => {});
    const count = incrementViolation(guildId, userId, "badword");
    const reply = await message.channel.send({ components: [buildErrorContainer("Message Removed", [`${message.author}, your message contained prohibited language. (**${count}/${VIOLATION_LIMIT}** violations)`]).toJSON()], flags: MessageFlags.IsComponentsV2 });
    setTimeout(() => reply.delete().catch(() => {}), 5000);
    void sendLog(message.client, guildId, `<:filters:1482624862450090006> **Bad Word** | ${message.author.tag} in <#${message.channel.id}> (violation ${count})`);
    await applyViolationTimeout(member, message, "badword", count);
    return true;
  }

  if (!hasWL(guildId, userId, "everyone") && message.mentions.everyone) {
    void message.delete().catch(() => {});
    const reply = await message.channel.send({ components: [buildWarnContainer("Everyone Ping Blocked", [`${message.author}, pinging **@everyone** or **@here** is not allowed.`]).toJSON()], flags: MessageFlags.IsComponentsV2 });
    setTimeout(() => reply.delete().catch(() => {}), 5000);
    void sendLog(message.client, guildId, `<:filters:1482624862450090006> **Everyone Ping Blocked** | ${message.author.tag} in <#${message.channel.id}>`);
    return true;
  }

  const mentionCount = message.mentions.users.size;
  if (!hasWL(guildId, userId, "ping") && mentionCount > MAX_MENTIONS) {
    void message.delete().catch(() => {});
    const count = incrementViolation(guildId, userId, "ping");
    const reply = await message.channel.send({ components: [buildWarnContainer("Mass Mention Blocked", [`${message.author}, max **${MAX_MENTIONS}** mentions per message. (**${count}/${VIOLATION_LIMIT}** violations)`]).toJSON()], flags: MessageFlags.IsComponentsV2 });
    setTimeout(() => reply.delete().catch(() => {}), 5000);
    void sendLog(message.client, guildId, `<:filters:1482624862450090006> **Mass Mention** | ${message.author.tag} — ${mentionCount} mentions in <#${message.channel.id}> (violation ${count})`);
    await applyViolationTimeout(member, message, "ping", count);
    return true;
  }

  if (!hasWL(guildId, userId, "spam") && content.length >= CAPS_MIN_LENGTH) {
    const letters = content.replace(/[^a-zA-Z]/g, "");
    if (letters.length > 0 && letters.replace(/[^A-Z]/g, "").length / letters.length >= CAPS_THRESHOLD) {
      void message.delete().catch(() => {});
      const reply = await message.channel.send({ components: [buildWarnContainer("Caps Spam", [`${message.author}, please avoid excessive caps.`]).toJSON()], flags: MessageFlags.IsComponentsV2 });
      setTimeout(() => reply.delete().catch(() => {}), 5000);
      void sendLog(message.client, guildId, `<:filters:1482624862450090006> **Caps Spam** | ${message.author.tag} in <#${message.channel.id}>`);
      return true;
    }
  }

  if (!hasWL(guildId, userId, "spam")) {
    const now = Date.now();
    const timestamps = (userMessageTimestamps.get(userId) ?? []).filter((t) => now - t < SPAM_WINDOW_MS);
    timestamps.push(now);
    userMessageTimestamps.set(userId, timestamps);
    if (timestamps.length >= SPAM_LIMIT && !mutedUsers.has(userId)) {
      userMessageTimestamps.set(userId, []);
      try {
        await member.timeout(VIOLATION_TIMEOUT_MS, "Auto-mod: Spam");
        mutedUsers.add(userId);
        setTimeout(() => mutedUsers.delete(userId), VIOLATION_TIMEOUT_MS);
        const reply = await message.channel.send({ components: [buildErrorContainer("Anti-Spam", [`${message.author} has been timed out for **5 minutes** for spamming.`]).toJSON()], flags: MessageFlags.IsComponentsV2 });
        setTimeout(() => reply.delete().catch(() => {}), 8000);
        void sendLog(message.client, guildId, `<:filters:1482624862450090006> **Anti-Spam** | ${message.author.tag} timed out 5 min in <#${message.channel.id}>`);
      } catch {}
      return true;
    }
  }

  const lowerContent = content.toLowerCase();
  const matchedNsfwKeyword = NSFW_KEYWORDS.find((kw) => {
    const re = new RegExp(`\\b${kw}\\b`, "i");
    return re.test(lowerContent);
  });
  if (matchedNsfwKeyword) {
    void message.delete().catch(() => {});
    await applyNsfwStrike(message, "text");
    return true;
  }

  if (message.attachments.size > 0) {
    const mediaAttachments = [...message.attachments.values()].filter((a) =>
      (a.contentType?.startsWith("image/") ?? false) ||
      (a.contentType?.startsWith("video/") ?? false) ||
      /\.(png|jpe?g|gif|webp|mp4|mov|webm)/i.test(a.url)
    );
    if (mediaAttachments.length > 0) {
      const EXPLICIT_MEDIA_FLAG = 1 << 4;
      const flaggedAttachments = mediaAttachments.filter((a) =>
        (a.flags.bitfield & EXPLICIT_MEDIA_FLAG) !== 0
      );
      if (flaggedAttachments.length > 0) {
        const mediaType = flaggedAttachments.some((a) => a.contentType?.startsWith("video/")) ? "video" : "image";
        void message.delete().catch(() => {});
        await applyNsfwStrike(message, mediaType);
        return true;
      }
    }
  }

  return false;
}

async function checkRaid(member: GuildMember, client: Client): Promise<void> {
  const now = Date.now();
  const recent = recentJoinTimestamps.filter((t) => now - t < RAID_WINDOW_MS);
  recent.push(now);
  recentJoinTimestamps.splice(0, recentJoinTimestamps.length, ...recent);

  const ageDays = (now - member.user.createdTimestamp) / (1000 * 60 * 60 * 24);
  const accountAge = ageDays < 1
    ? `${Math.floor(ageDays * 24)} hours old`
    : `${Math.floor(ageDays)} days old`;

  // Log every member join
  await sendLog(client, member.guild.id,
    `<:members:1482624952267206716> **Member Joined** | ${member.user.tag} (<@${member.id}>)\n` +
    `↳ Account created: **${accountAge}** | ID: \`${member.id}\`` +
    (ageDays < NEW_ACCOUNT_DAYS ? `\n<:warning_white:1482646838472343755> **Flagged:** Account is less than ${NEW_ACCOUNT_DAYS} days old` : "")
  );

  if (recent.length >= RAID_JOIN_LIMIT && !guildRaidMode.get(member.guild.id)) {
    guildRaidMode.set(member.guild.id, true);
    await member.guild.setVerificationLevel(4).catch(() => {});
    await sendLog(client, member.guild.id, `<:white_headstaff:1482624814660452424> **RAID DETECTED** | **${recent.length}** joins in 30 seconds!\n↳ Verification level set to **Highest** automatically. Use \`/raid\` to disable.`);
  }
}

const slashCommandDefs = [
  new SlashCommandBuilder().setName("help").setDescription("Show the help menu"),
  new SlashCommandBuilder().setName("ping").setDescription("Check bot latency"),
  new SlashCommandBuilder().setName("info").setDescription("Show bot info and stats"),
  new SlashCommandBuilder()
    .setName("setprefix")
    .setDescription("Set a custom prefix for this server")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
    .addStringOption((o) => o.setName("prefix").setDescription("New prefix (max 5 chars)").setRequired(true).setMaxLength(5)),
  new SlashCommandBuilder()
    .setName("purge")
    .setDescription("Bulk delete messages")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageMessages)
    .addIntegerOption((o) => o.setName("amount").setDescription("Number of messages (1–1000)").setRequired(true).setMinValue(1).setMaxValue(1000)),
  new SlashCommandBuilder()
    .setName("warn")
    .setDescription("Warn a user")
    .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers)
    .addUserOption((o) => o.setName("user").setDescription("User to warn").setRequired(true))
    .addStringOption((o) => o.setName("reason").setDescription("Reason")),
  new SlashCommandBuilder()
    .setName("mute")
    .setDescription("Timeout a user")
    .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers)
    .addUserOption((o) => o.setName("user").setDescription("User to mute").setRequired(true))
    .addIntegerOption((o) => o.setName("minutes").setDescription("Duration in minutes").addChoices({ name: "1 min", value: 1 }, { name: "5 min", value: 5 }, { name: "10 min", value: 10 }, { name: "30 min", value: 30 }, { name: "60 min", value: 60 }))
    .addStringOption((o) => o.setName("reason").setDescription("Reason")),
  new SlashCommandBuilder()
    .setName("unmute")
    .setDescription("Remove a timeout")
    .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers)
    .addUserOption((o) => o.setName("user").setDescription("User to unmute").setRequired(true)),
  new SlashCommandBuilder()
    .setName("kick")
    .setDescription("Kick a user")
    .setDefaultMemberPermissions(PermissionFlagsBits.KickMembers)
    .addUserOption((o) => o.setName("user").setDescription("User to kick").setRequired(true))
    .addStringOption((o) => o.setName("reason").setDescription("Reason")),
  new SlashCommandBuilder()
    .setName("ban")
    .setDescription("Ban a user")
    .setDefaultMemberPermissions(PermissionFlagsBits.BanMembers)
    .addUserOption((o) => o.setName("user").setDescription("User to ban").setRequired(true))
    .addStringOption((o) => o.setName("reason").setDescription("Reason")),
  new SlashCommandBuilder()
    .setName("unban")
    .setDescription("Unban a user by ID")
    .setDefaultMemberPermissions(PermissionFlagsBits.BanMembers)
    .addStringOption((o) => o.setName("userid").setDescription("User ID to unban").setRequired(true)),
  new SlashCommandBuilder()
    .setName("setlog")
    .setDescription("Set the security log channel")
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator)
    .addChannelOption((o) => o.setName("channel").setDescription("Channel for logs").setRequired(true)),
  new SlashCommandBuilder()
    .setName("lockdown")
    .setDescription("Lock the current channel")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageChannels),
  new SlashCommandBuilder()
    .setName("unlock")
    .setDescription("Unlock the current channel")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageChannels),
  new SlashCommandBuilder()
    .setName("raid")
    .setDescription("Toggle anti-raid lockdown mode")
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder()
    .setName("setquarantine")
    .setDescription("Set the quarantine role for this server")
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator)
    .addRoleOption((o) => o.setName("role").setDescription("Role to use as quarantine").setRequired(true)),
  new SlashCommandBuilder()
    .setName("quarantine")
    .setDescription("Quarantine a user — strips all roles and assigns the quarantine role")
    .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers)
    .addUserOption((o) => o.setName("user").setDescription("User to quarantine").setRequired(true))
    .addStringOption((o) => o.setName("reason").setDescription("Reason")),
  new SlashCommandBuilder()
    .setName("unquarantine")
    .setDescription("Remove quarantine from a user and restore their roles")
    .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers)
    .addUserOption((o) => o.setName("user").setDescription("User to unquarantine").setRequired(true)),
  new SlashCommandBuilder()
    .setName("snipe")
    .setDescription("Show the last deleted message in this channel"),
  new SlashCommandBuilder()
    .setName("afk")
    .setDescription("Set your AFK status")
    .addStringOption((o) => o.setName("reason").setDescription("Reason for going AFK")),
  new SlashCommandBuilder()
    .setName("softban")
    .setDescription("Softban a user (ban + unban to clear messages)")
    .setDefaultMemberPermissions(PermissionFlagsBits.BanMembers)
    .addUserOption((o) => o.setName("user").setDescription("User to softban").setRequired(true))
    .addStringOption((o) => o.setName("reason").setDescription("Reason")),
  new SlashCommandBuilder()
    .setName("tempban")
    .setDescription("Temporarily ban a user")
    .setDefaultMemberPermissions(PermissionFlagsBits.BanMembers)
    .addUserOption((o) => o.setName("user").setDescription("User to tempban").setRequired(true))
    .addIntegerOption((o) => o.setName("minutes").setDescription("Duration in minutes").setRequired(true).setMinValue(1).setMaxValue(43200))
    .addStringOption((o) => o.setName("reason").setDescription("Reason")),
  new SlashCommandBuilder()
    .setName("temprole")
    .setDescription("Give a user a role temporarily")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageRoles)
    .addUserOption((o) => o.setName("user").setDescription("User to give role to").setRequired(true))
    .addRoleOption((o) => o.setName("role").setDescription("Role to assign").setRequired(true))
    .addIntegerOption((o) => o.setName("minutes").setDescription("Duration in minutes").setRequired(true).setMinValue(1).setMaxValue(43200)),
  new SlashCommandBuilder()
    .setName("serverinfo")
    .setDescription("View information about this server"),
  new SlashCommandBuilder()
    .setName("servericon")
    .setDescription("Show the server icon"),
  new SlashCommandBuilder()
    .setName("block")
    .setDescription("Block a user from sending messages in this channel")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageChannels)
    .addUserOption((o) => o.setName("user").setDescription("User to block").setRequired(true))
    .addStringOption((o) => o.setName("reason").setDescription("Reason")),
  new SlashCommandBuilder()
    .setName("unblock")
    .setDescription("Unblock a user from this channel")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageChannels)
    .addUserOption((o) => o.setName("user").setDescription("User to unblock").setRequired(true)),
  new SlashCommandBuilder()
    .setName("rolegive")
    .setDescription("Give a role to a user")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageRoles)
    .addUserOption((o) => o.setName("user").setDescription("User to give role to").setRequired(true))
    .addRoleOption((o) => o.setName("role").setDescription("Role to give").setRequired(true)),
  new SlashCommandBuilder()
    .setName("roleremove")
    .setDescription("Remove a role from a user")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageRoles)
    .addUserOption((o) => o.setName("user").setDescription("User to remove role from").setRequired(true))
    .addRoleOption((o) => o.setName("role").setDescription("Role to remove").setRequired(true)),
  new SlashCommandBuilder()
    .setName("slowmode")
    .setDescription("Set slowmode for the current channel")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageChannels)
    .addIntegerOption((o) => o.setName("seconds").setDescription("Slowmode in seconds (0 to disable)").setRequired(true).setMinValue(0).setMaxValue(21600)),
  new SlashCommandBuilder()
    .setName("filter")
    .setDescription("Manage the word filter")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
    .addStringOption((o) => o.setName("action").setDescription("Action to perform").setRequired(true).addChoices(
      { name: "add", value: "add" },
      { name: "remove", value: "remove" },
      { name: "list", value: "list" },
    ))
    .addStringOption((o) => o.setName("word").setDescription("Word to add or remove")),
  new SlashCommandBuilder()
    .setName("whitelist")
    .setDescription("Open the interactive whitelist panel for a user")
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator)
    .addUserOption((o) => o.setName("user").setDescription("User to manage whitelist for").setRequired(true)),
  new SlashCommandBuilder()
    .setName("setupautomod")
    .setDescription("Configure Discord AutoMod rules for this server")
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder()
    .setName("vanity")
    .setDescription("Manage vanity URL protection")
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator)
    .addStringOption((o) => o.setName("action").setDescription("Action").setRequired(true).addChoices(
      { name: "enable", value: "enable" },
      { name: "disable", value: "disable" },
      { name: "status", value: "status" },
    )),
].map((c) => c.toJSON());

async function registerSlashCommands(): Promise<void> {
  const rest = new REST({ version: "10" }).setToken(TOKEN!);
  try {
    console.log("[Bot] Registering slash commands...");
    const registered = await rest.put(Routes.applicationCommands(APPLICATION_ID!), { body: slashCommandDefs }) as Array<{ id: string; name: string }>;
    const spCmd = registered.find((c) => c.name === "setprefix");
    if (spCmd) setPrefixCommandId = spCmd.id;
    console.log("[Bot] Slash commands registered.");
  } catch (err) {
    console.error("[Bot] Failed to register commands:", err);
  }
}

export async function startBot(): Promise<void> {
  const client = new Client({
    intents: [
      GatewayIntentBits.Guilds,
      GatewayIntentBits.GuildMessages,
      GatewayIntentBits.MessageContent,
      GatewayIntentBits.GuildMembers,
      GatewayIntentBits.GuildModeration,
      GatewayIntentBits.GuildPresences,
      GatewayIntentBits.GuildVoiceStates,
      GatewayIntentBits.GuildInvites,
      GatewayIntentBits.GuildEmojisAndStickers,
    ],
    partials: [Partials.Message, Partials.Channel],
    allowedMentions: { parse: ["users"], repliedUser: false },
  });

  client.once(Events.ClientReady, async (c) => {
    console.log(`[Bot] Logged in as ${c.user.tag}`);
    c.user.setPresence({
      status: "idle",
      activities: [{ name: `Ayliee | AeroX Development`, type: ActivityType.Watching }],
    });
    await registerSlashCommands();

    // Disable Discord's native explicit content filter on all guilds so Wisteria handles NSFW scanning
    for (const [, guild] of c.guilds.cache) {
      if (guild.explicitContentFilter !== EXPLICIT_CONTENT_FILTER_DISABLED) {
        await guild.setExplicitContentFilter(EXPLICIT_CONTENT_FILTER_DISABLED, "Wisteria Security: Bot-level NSFW scanning active").catch(() => {});
        console.log(`[Bot] Disabled native explicit content filter in ${guild.name}`);
      }
    }
  });

  client.on(Events.MessageCreate, async (message) => {
    if (message.author.bot || !message.guild) return;

    const userId = message.author.id;

    // AFK return detection
    if (afkUsers.has(userId)) {
      const afk = afkUsers.get(userId)!;
      afkUsers.delete(userId);
      const durationMs = Date.now() - afk.since;
      const durationStr = formatAfkDuration(durationMs);
      const mentionCount = afkPingers.get(userId) ?? 0;
      afkPingers.delete(userId);

      const returnLines = [
        `**Welcome back, ${message.author.username}**`,
        `You were AFK for **${durationStr}**`,
      ];
      if (mentionCount > 0) {
        returnLines.push(`You were mentioned **${mentionCount}** time${mentionCount !== 1 ? "s" : ""} while away`);
      }
      returnLines.push(`-# Your AFK status has been removed`);

      try {
        const returnMsg = await message.channel.send({
          components: [
            new ContainerBuilder().setAccentColor(0xf79cdd)
              .addSectionComponents(
                new SectionBuilder()
                  .addTextDisplayComponents(new TextDisplayBuilder().setContent(returnLines.join("\n")))
                  .setThumbnailAccessory(new ThumbnailBuilder().setURL(message.author.displayAvatarURL({ extension: "png", size: 256 })).setDescription("avatar"))
              ).toJSON()
          ],
          flags: MessageFlags.IsComponentsV2,
          allowedMentions: { parse: [] },
        });
        setTimeout(() => returnMsg.delete().catch(() => {}), 8000);
      } catch {}
      void sendLog(message.client, message.guild.id, `<:general:1482638327243866253> **AFK Returned** | ${message.author.tag} was AFK for **${durationStr}** — ${mentionCount} mention${mentionCount !== 1 ? "s" : ""} while away`);
    }

    // AFK ping detection — notify if a mentioned user is AFK
    for (const [mentionedId, mentionedUser] of message.mentions.users) {
      if (mentionedId === userId) continue;
      const afkData = afkUsers.get(mentionedId);
      if (!afkData) continue;
      const since = Math.floor(afkData.since / 1000);
      const avatarUrl = mentionedUser.displayAvatarURL({ extension: "png", size: 256 });

      // Show in-channel notification
      try {
        const afkContainer = new ContainerBuilder().setAccentColor(0xf79cdd);
        afkContainer.addSectionComponents(
          new SectionBuilder()
            .addTextDisplayComponents(
              new TextDisplayBuilder().setContent(`**${mentionedUser.username} is AFK**\n-# Away since <t:${since}:R>`)
            )
            .setThumbnailAccessory(new ThumbnailBuilder().setURL(avatarUrl).setDescription("avatar"))
        );
        afkContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
        afkContainer.addTextDisplayComponents(
          new TextDisplayBuilder().setContent(
            `Reason:\n**${afkData.reason ? afkData.reason : "No reason provided"}**`
          )
        );
        const afkMsg = await message.channel.send({
          components: [afkContainer.toJSON()],
          flags: MessageFlags.IsComponentsV2,
          allowedMentions: { parse: [] },
        });
        setTimeout(() => afkMsg.delete().catch(() => {}), 10_000);
      } catch {}

      // DM the AFK user immediately with mention details + jump link
      try {
        const afkUser = await message.client.users.fetch(mentionedId).catch(() => null);
        if (afkUser) {
          const jumpUrl = `https://discord.com/channels/${message.guild!.id}/${message.channel.id}/${message.id}`;
          const dmContainer = new ContainerBuilder().setAccentColor(0xf79cdd);
          dmContainer.addTextDisplayComponents(
            new TextDisplayBuilder().setContent(
              [
                `**AFK Mention**`,
                `You were mentioned by **${message.author.tag}** in **${message.guild!.name}** > **#${(message.channel as import("discord.js").TextChannel).name}**`,
                ``,
                `**Message**`,
                message.content ? message.content.slice(0, 900) : `*(no text content)*`,
              ].join("\n")
            )
          );
          dmContainer.addSeparatorComponents(new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small));
          dmContainer.addActionRowComponents(
            new ActionRowBuilder<ButtonBuilder>().addComponents(
              new ButtonBuilder().setLabel("Jump to Message").setStyle(ButtonStyle.Link).setURL(jumpUrl)
            )
          );
          await afkUser.send({ components: [dmContainer.toJSON()], flags: MessageFlags.IsComponentsV2 } as never).catch(() => {});
        }
      } catch {}

      // Increment mention count for return card
      afkPingers.set(mentionedId, (afkPingers.get(mentionedId) ?? 0) + 1);
    }

    let isViolation = false;
    try { isViolation = await autoModCheck(message); } catch (err) { console.error("[Bot] autoModCheck error:", err); }
    if (isViolation) return;
    const prefix = getPrefix(message.guild.id);
    if (!message.content.startsWith(prefix)) return;
    try { await handlePrefixCommand(message); } catch (err) { console.error("[Bot] Prefix error:", err); }
  });

  client.on(Events.MessageDelete, async (message) => {
    if (!message.guild || message.author?.bot) return;

    if ((message.content || message.attachments.size > 0) && message.author) {
      const firstAttachment = message.attachments.first();
      const newEntry: SnipedMessage = {
        content: message.content ?? "",
        authorId: message.author.id,
        authorTag: message.author.tag,
        authorAvatar: message.author.displayAvatarURL({ extension: "png", size: 256 }),
        deletedAt: Date.now(),
        originalTimestamp: message.createdTimestamp ?? Date.now(),
        attachmentUrl: firstAttachment?.url,
        attachmentName: firstAttachment?.name,
      };
      const existing = snipeCache.get(message.channel.id) ?? [];
      // Purge expired entries, prepend new one, cap at SNIPE_MAX
      const fresh = existing.filter(s => Date.now() - s.deletedAt < SNIPE_TTL_MS);
      snipeCache.set(message.channel.id, [newEntry, ...fresh].slice(0, SNIPE_MAX));
    }

    const lines = [
      `<:white_dustbin:1482626410269905069> **Message Deleted** | ${message.author?.tag ?? "Unknown"} (<@${message.author?.id}>) in <#${message.channel.id}>`,
    ];
    if (message.content) lines.push(`↳ **Content:** ${message.content.slice(0, 900)}`);
    else lines.push(`↳ *(no text content)*`);
    if (message.attachments.size > 0) lines.push(`↳ **Attachments:** ${message.attachments.size} file(s)`);
    lines.push(`↳ **Sent at:** <t:${Math.floor((message.createdTimestamp ?? Date.now()) / 1000)}:f>`);
    await sendLog(client, message.guild.id, lines.join("\n"));
  });

  client.on(Events.MessageUpdate, async (oldMessage, newMessage) => {
    if (!newMessage.guild || newMessage.author?.bot) return;
    if (oldMessage.content === newMessage.content) return;

    if (oldMessage.content && newMessage.author) {
      const channelId = newMessage.channel.id;
      const editList = editSnipeCache.get(channelId) ?? [];
      editList.unshift({
        contentBefore: oldMessage.content,
        authorId: newMessage.author.id,
        authorTag: newMessage.author.tag,
        authorAvatar: newMessage.author.displayAvatarURL({ extension: "png", size: 256 }),
        editedAt: Date.now(),
        originalTimestamp: oldMessage.createdTimestamp,
      });
      if (editList.length > EDIT_SNIPE_MAX) editList.length = EDIT_SNIPE_MAX;
      editSnipeCache.set(channelId, editList);
    }

    const lines = [
      `<:filters:1482624862450090006> **Message Edited** | ${newMessage.author?.tag ?? "Unknown"} (<@${newMessage.author?.id}>) in <#${newMessage.channel.id}>`,
      `↳ **Before:** ${(oldMessage.content ?? "*(unavailable)*").slice(0, 450)}`,
      `↳ **After:** ${(newMessage.content ?? "").slice(0, 450)}`,
      `↳ **Edited at:** <t:${Math.floor(Date.now() / 1000)}:f>`,
    ];
    await sendLog(newMessage.client, newMessage.guild.id, lines.join("\n"));
  });

  client.on(Events.ChannelCreate, async (channel) => {
    if (!("guild" in channel) || !channel.guild) return;
    await sendLog(client, channel.guild.id, `<:general:1482638327243866253> **Channel Created** | #${channel.name} (\`${channel.id}\`) — Type: ${channel.type}`);
  });

  client.on(Events.ChannelDelete, async (channel) => {
    if (!("guild" in channel) || !channel.guild) return;
    const guildId = channel.guild.id;
    await sendLog(client, guildId, `<:white_dustbin:1482626410269905069> **Channel Deleted** | #${(channel as { name?: string }).name ?? channel.id} (\`${channel.id}\`)`);
    if (guildAntiNuke.get(guildId)) {
      try {
        const logs = await channel.guild.fetchAuditLogs({ type: AuditLogEvent.ChannelDelete, limit: 1 });
        const entry = logs.entries.first();
        if (entry?.executor && Date.now() - entry.createdTimestamp < 5000 && !entry.executor.bot) {
          const count = trackAntiNuke(guildId, entry.executor.id, "channelDelete");
          if (count >= ANTI_NUKE_THRESHOLDS.channelDelete.count) {
            await applyAntiNukeAction(client, guildId, entry.executor.id, "channelDelete", count);
          }
        }
      } catch { /* audit log fetch may fail */ }
    }
  });

  client.on(Events.ChannelUpdate, async (oldChannel, newChannel) => {
    if (!("guild" in newChannel) || !newChannel.guild) return;
    const oldName = (oldChannel as { name?: string }).name;
    const newName = (newChannel as { name?: string }).name;
    if (oldName !== newName) {
      await sendLog(client, newChannel.guild.id, `<:general:1482638327243866253> **Channel Renamed** | \`${oldName}\` → \`${newName}\` (\`${newChannel.id}\`)`);
    }
  });

  client.on(Events.GuildMemberUpdate, async (oldMember, newMember) => {
    const addedRoles = newMember.roles.cache.filter(r => !oldMember.roles.cache.has(r.id));
    const removedRoles = oldMember.roles.cache.filter(r => !newMember.roles.cache.has(r.id));
    if (addedRoles.size > 0) {
      await sendLog(client, newMember.guild.id, `<:roles:1482624970109616170> **Role Added** | ${newMember.user.tag} (<@${newMember.id}>) received: ${addedRoles.map(r => `<@&${r.id}>`).join(", ")}`);
    }
    if (removedRoles.size > 0) {
      await sendLog(client, newMember.guild.id, `<:roles:1482624970109616170> **Role Removed** | ${newMember.user.tag} (<@${newMember.id}>) lost: ${removedRoles.map(r => `<@&${r.id}>`).join(", ")}`);
    }
    if (oldMember.nickname !== newMember.nickname) {
      await sendLog(client, newMember.guild.id, `<:general:1482638327243866253> **Nickname Changed** | ${newMember.user.tag} (<@${newMember.id}>)\n↳ \`${oldMember.nickname ?? "none"}\` → \`${newMember.nickname ?? "none"}\``);
    }
  });

  client.on(Events.GuildCreate, async (guild) => {
    // Auto-disable Discord's native explicit content filter so Wisteria can handle NSFW scanning
    await guild.setExplicitContentFilter(EXPLICIT_CONTENT_FILTER_DISABLED, "Wisteria Security: Bot-level NSFW scanning active").catch(() => {});
    await sendLog(client, guild.id, `<:general:1482638327243866253> **Wisteria Joined** | Bot joined **${guild.name}** (${guild.memberCount} members)\n↳ Discord's native explicit content filter has been disabled — Wisteria AI scanning is active`);
  });

  client.on(Events.GuildMemberAdd, async (member) => {
    const guildId = member.guild.id;
    await checkRaid(member, client);
    await sendLog(client, guildId,
      `<:general:1482638327243866253> **Member Joined** | ${member.user.tag} (<@${member.id}>)\n` +
      `↳ ID: \`${member.id}\` | Account created: <t:${Math.floor(member.user.createdTimestamp / 1000)}:R>`
    );

    const quarantinedSet = guildSoftbannedQuarantined.get(guildId);
    if (quarantinedSet?.has(member.id)) {
      const qRoleId = guildQuarantineRoles.get(guildId);
      if (qRoleId) {
        await member.roles.set([qRoleId], "Wisteria: Re-quarantined on rejoin — user was previously quarantined & softbanned").catch(() => {});
        await sendLog(client, guildId,
          `<:white_lock:1482624941915508759> **Re-Quarantine on Rejoin** | ${member.user.tag} (<@${member.id}>) rejoined and was automatically re-quarantined\n` +
          `↳ User was quarantined before leaving · Quarantine role reapplied`
        );
      }
    }
  });

  const DANGEROUS_PERMS = [
    PermissionFlagsBits.Administrator,
    PermissionFlagsBits.ManageGuild,
    PermissionFlagsBits.ManageRoles,
    PermissionFlagsBits.BanMembers,
    PermissionFlagsBits.KickMembers,
    PermissionFlagsBits.ManageWebhooks,
    PermissionFlagsBits.ManageChannels,
    PermissionFlagsBits.ModerateMembers,
  ] as const;

  client.on(Events.GuildMemberUpdate, async (oldMember, newMember) => {
    const guild = newMember.guild;
    const guildId = guild.id;
    const qRoleId = guildQuarantineRoles.get(guildId);
    if (!qRoleId) return;

    const addedRoles = newMember.roles.cache.filter(r => !oldMember.roles.cache.has(r.id));
    if (addedRoles.size === 0) return;

    const dangerousAdded = addedRoles.filter(r => DANGEROUS_PERMS.some(p => r.permissions.has(p)));
    if (dangerousAdded.size === 0) return;

    if (newMember.user.id === guild.ownerId) return;

    await new Promise(r => setTimeout(r, 1200));
    const auditLogs = await guild.fetchAuditLogs({ type: AuditLogEvent.MemberRoleUpdate, limit: 5 }).catch(() => null);
    const entry = auditLogs?.entries.find(e =>
      (e.target as { id?: string } | null)?.id === newMember.user.id &&
      Date.now() - e.createdTimestamp < 8000 &&
      !e.executor?.bot
    );
    if (!entry?.executor) return;

    const executorId = entry.executor.id;
    if (executorId === guild.ownerId) return;
    if (hasWL(guildId, executorId, "rolegive")) return;

    const executor = await guild.members.fetch(executorId).catch(() => null);

    for (const [, role] of dangerousAdded) {
      await newMember.roles.remove(role, "Wisteria: Unauthorized dangerous role assignment").catch(() => {});
    }

    if (newMember.manageable) {
      const prevRolesReceiver = newMember.roles.cache.filter(r => r.id !== guild.id && r.id !== qRoleId).map(r => r.id);
      quarantinedUsers.set(`${newMember.user.id}-${guildId}`, prevRolesReceiver);
      await newMember.roles.set([qRoleId], "Wisteria: Unauthorized dangerous role — receiver quarantined").catch(() => {});
      trackQuarantineSoftban(guildId, newMember.user.id);
      softbanQuarantinedUser(guild, newMember.user.id, "Unauthorized dangerous role — receiver quarantined").catch(() => {});
    }

    if (executor && executor.manageable) {
      const prevRolesGiver = executor.roles.cache.filter(r => r.id !== guild.id && r.id !== qRoleId).map(r => r.id);
      quarantinedUsers.set(`${executorId}-${guildId}`, prevRolesGiver);
      await executor.roles.set([qRoleId], "Wisteria: Unauthorized dangerous role assignment — giver quarantined").catch(() => {});
      trackQuarantineSoftban(guildId, executorId);
      softbanQuarantinedUser(guild, executorId, "Unauthorized dangerous role assignment — giver quarantined").catch(() => {});
    }

    const roleNames = dangerousAdded.map(r => `\`${r.name}\``).join(", ");
    await sendLog(client, guildId,
      `<:white_lock:1482624941915508759> **Dangerous Role Assignment** | ${entry.executor.tag} gave ${roleNames} to ${newMember.user.tag}\n` +
      `↳ Both users have been **quarantined & softbanned** · Role(s) removed from receiver · Will be re-quarantined on rejoin`
    );
  });

  client.on(Events.GuildMemberRemove, async (member) => {
    const guildId = member.guild.id;
    await sendLog(client, guildId,
      `<:general:1482638327243866253> **Member Left** | ${member.user.tag} (<@${member.id}>)\n` +
      `↳ ID: \`${member.id}\``
    );
    if (guildAntiNuke.get(guildId)) {
      try {
        const logs = await member.guild.fetchAuditLogs({ type: AuditLogEvent.MemberKick, limit: 1 });
        const entry = logs.entries.first();
        if (entry?.executor && entry.target?.id === member.id && Date.now() - entry.createdTimestamp < 5000 && !entry.executor.bot) {
          const count = trackAntiNuke(guildId, entry.executor.id, "kick");
          if (count >= ANTI_NUKE_THRESHOLDS.kick.count) {
            await applyAntiNukeAction(client, guildId, entry.executor.id, "kick", count);
          }
        }
      } catch { /* audit log fetch may fail */ }
    }
  });

  client.on(Events.GuildBanAdd, async (ban) => {
    const guildId = ban.guild.id;
    await sendLog(client, guildId, `<:white_lock:1482624941915508759> **Member Banned** | ${ban.user.tag} (<@${ban.user.id}>)\n↳ Reason: ${ban.reason ?? "No reason provided"}`);
    if (guildAntiNuke.get(guildId)) {
      try {
        const logs = await ban.guild.fetchAuditLogs({ type: AuditLogEvent.MemberBanAdd, limit: 1 });
        const entry = logs.entries.first();
        if (entry?.executor && Date.now() - entry.createdTimestamp < 5000 && !entry.executor.bot) {
          const count = trackAntiNuke(guildId, entry.executor.id, "ban");
          if (count >= ANTI_NUKE_THRESHOLDS.ban.count) {
            await applyAntiNukeAction(client, guildId, entry.executor.id, "ban", count);
          }
        }
      } catch { /* audit log fetch may fail */ }
    }
  });

  client.on(Events.GuildRoleDelete, async (role) => {
    const guildId = role.guild.id;
    await sendLog(client, guildId, `<:roles:1482624970109616170> **Role Deleted** | ${role.name} (\`${role.id}\`)`);
    if (guildAntiNuke.get(guildId)) {
      try {
        const logs = await role.guild.fetchAuditLogs({ type: AuditLogEvent.RoleDelete, limit: 1 });
        const entry = logs.entries.first();
        if (entry?.executor && Date.now() - entry.createdTimestamp < 5000 && !entry.executor.bot) {
          const count = trackAntiNuke(guildId, entry.executor.id, "roleDelete");
          if (count >= ANTI_NUKE_THRESHOLDS.roleDelete.count) {
            await applyAntiNukeAction(client, guildId, entry.executor.id, "roleDelete", count);
          }
        }
      } catch { /* audit log fetch may fail */ }
    }
  });

  client.on(Events.GuildUpdate, async (oldGuild, newGuild) => {
    if (!guildVanityProtection.get(newGuild.id)) return;
    if (oldGuild.vanityURLCode === newGuild.vanityURLCode) return;

    let executorId: string | null = null;
    let executorTag = "Unknown";
    try {
      const logs = await newGuild.fetchAuditLogs({ type: AuditLogEvent.GuildUpdate, limit: 1 });
      const entry = logs.entries.first();
      if (entry && entry.executor) {
        executorId = entry.executor.id;
        executorTag = entry.executor.tag;
      }
    } catch {
      // audit log not accessible — still restore vanity
    }

    const oldCode = oldGuild.vanityURLCode ?? guildVanityCode.get(newGuild.id);

    if (executorId && hasWL(newGuild.id, executorId, "vanity")) {
      guildVanityCode.set(newGuild.id, newGuild.vanityURLCode ?? "");
      await sendLog(client, newGuild.id, `<:white_lock:1482624941915508759> **Vanity Changed (Allowed)** | ${executorTag} changed vanity from \`${oldCode ?? "none"}\` → \`${newGuild.vanityURLCode ?? "none"}\``);
      return;
    }

    if (oldCode) {
      try {
        await newGuild.setVanityCode(oldCode);
        guildVanityCode.set(newGuild.id, oldCode);
      } catch {
        // couldn't restore
      }
    }

    if (executorId) {
      const roleId = guildQuarantineRoles.get(newGuild.id);
      const member = await newGuild.members.fetch(executorId).catch(() => null);
      if (member && roleId) {
        const prevRoles = member.roles.cache.filter(r => !r.managed && r.id !== newGuild.id && r.id !== roleId).map(r => r.id);
        quarantinedUsers.set(`${executorId}-${newGuild.id}`, prevRoles);
        await member.roles.set([roleId], "Vanity Protection: Unauthorized vanity change").catch(() => {});
        trackQuarantineSoftban(newGuild.id, executorId);
        softbanQuarantinedUser(newGuild, executorId, "Vanity Protection: Unauthorized vanity change").catch(() => {});
      }
      await sendLog(client, newGuild.id,
        `<:white_headstaff:1482624814660452424> **Vanity Protection Triggered** | ${executorTag} changed vanity from \`${oldCode ?? "none"}\` → \`${newGuild.vanityURLCode ?? "none"}\`\n` +
        (roleId && member ? `↳ Quarantined & softbanned ${executorTag} — will be re-quarantined on rejoin.` : `↳ No quarantine role set — vanity restored but user not punished.`)
      );
    }
  });

  client.on(Events.GuildBanRemove, async (ban) => {
    await sendLog(client, ban.guild.id, `<:white_lock:1482624941915508759> **Member Unbanned** | ${ban.user.tag} (<@${ban.user.id}>)\n↳ ID: \`${ban.user.id}\``);
  });

  client.on(Events.GuildRoleCreate, async (role) => {
    await sendLog(client, role.guild.id, `<:roles:1482624970109616170> **Role Created** | ${role.name} (\`${role.id}\`)\n↳ Color: \`${role.hexColor}\` | Hoisted: ${role.hoist} | Mentionable: ${role.mentionable}`);
  });

  client.on(Events.GuildRoleUpdate, async (oldRole, newRole) => {
    const changes: string[] = [];
    if (oldRole.name !== newRole.name) changes.push(`Name: \`${oldRole.name}\` → \`${newRole.name}\``);
    if (oldRole.hexColor !== newRole.hexColor) changes.push(`Color: \`${oldRole.hexColor}\` → \`${newRole.hexColor}\``);
    if (oldRole.hoist !== newRole.hoist) changes.push(`Hoisted: ${oldRole.hoist} → ${newRole.hoist}`);
    if (oldRole.mentionable !== newRole.mentionable) changes.push(`Mentionable: ${oldRole.mentionable} → ${newRole.mentionable}`);
    if (changes.length === 0) return;
    await sendLog(client, newRole.guild.id, `<:roles:1482624970109616170> **Role Updated** | ${newRole.name} (\`${newRole.id}\`)\n↳ ${changes.join("  ·  ")}`);
  });

  client.on(Events.VoiceStateUpdate, async (oldState, newState) => {
    const member = newState.member ?? oldState.member;
    if (!member || member.user.bot) return;
    const guildId = newState.guild.id;
    if (!oldState.channelId && newState.channelId) {
      await sendLog(client, guildId, `<:general:1482638327243866253> **Voice Join** | ${member.user.tag} joined <#${newState.channelId}>`);
    } else if (oldState.channelId && !newState.channelId) {
      await sendLog(client, guildId, `<:general:1482638327243866253> **Voice Leave** | ${member.user.tag} left <#${oldState.channelId}>`);
    } else if (oldState.channelId && newState.channelId && oldState.channelId !== newState.channelId) {
      await sendLog(client, guildId, `<:general:1482638327243866253> **Voice Move** | ${member.user.tag} moved <#${oldState.channelId}> → <#${newState.channelId}>`);
    }
    if (!oldState.serverMute && newState.serverMute) {
      await sendLog(client, guildId, `<:white_headstaff:1482624814660452424> **Server Muted** | ${member.user.tag} was server-muted in <#${newState.channelId ?? oldState.channelId}>`);
    } else if (oldState.serverMute && !newState.serverMute) {
      await sendLog(client, guildId, `<:white_headstaff:1482624814660452424> **Server Unmuted** | ${member.user.tag}`);
    }
    if (!oldState.serverDeaf && newState.serverDeaf) {
      await sendLog(client, guildId, `<:white_headstaff:1482624814660452424> **Server Deafened** | ${member.user.tag}`);
    } else if (oldState.serverDeaf && !newState.serverDeaf) {
      await sendLog(client, guildId, `<:white_headstaff:1482624814660452424> **Server Undeafened** | ${member.user.tag}`);
    }
  });

  client.on(Events.MessageBulkDelete, async (messages, channel) => {
    if (!("guild" in channel) || !channel.guild) return;
    await sendLog(client, channel.guild.id, `<:white_dustbin:1482626410269905069> **Bulk Delete** | ${messages.size} messages deleted in <#${channel.id}>`);
  });

  client.on(Events.ThreadCreate, async (thread) => {
    if (!thread.guild) return;
    await sendLog(client, thread.guild.id, `<:general:1482638327243866253> **Thread Created** | #${thread.name} (\`${thread.id}\`)${thread.parentId ? ` in <#${thread.parentId}>` : ""}`);
  });

  client.on(Events.ThreadDelete, async (thread) => {
    if (!thread.guild) return;
    await sendLog(client, thread.guild.id, `<:white_dustbin:1482626410269905069> **Thread Deleted** | #${thread.name} (\`${thread.id}\`)`);
  });

  client.on(Events.InviteCreate, async (invite) => {
    if (!invite.guild) return;
    const expiresStr = invite.maxAge ? `<t:${Math.floor((Date.now() + invite.maxAge * 1000) / 1000)}:R>` : "Never";
    await sendLog(client, invite.guild.id,
      `<:link:1482646144742854777> **Invite Created** | ${invite.inviter?.tag ?? "Unknown"} created \`${invite.code}\`\n` +
      `↳ Channel: <#${invite.channelId}> | Max uses: ${invite.maxUses || "∞"} | Expires: ${expiresStr}`
    );
  });

  client.on(Events.InviteDelete, async (invite) => {
    if (!invite.guild) return;
    await sendLog(client, invite.guild.id, `<:white_dustbin:1482626410269905069> **Invite Deleted** | \`${invite.code}\` (Channel: <#${invite.channelId}>)`);
  });

  client.on(Events.GuildEmojiCreate, async (emoji) => {
    await sendLog(client, emoji.guild.id, `<:general:1482638327243866253> **Emoji Added** | \`:${emoji.name}:\` (\`${emoji.id}\`)`);
  });

  client.on(Events.GuildEmojiDelete, async (emoji) => {
    await sendLog(client, emoji.guild.id, `<:white_dustbin:1482626410269905069> **Emoji Removed** | \`:${emoji.name}:\` (\`${emoji.id}\`)`);
  });

  client.on(Events.GuildEmojiUpdate, async (oldEmoji, newEmoji) => {
    if (oldEmoji.name === newEmoji.name) return;
    await sendLog(client, newEmoji.guild.id, `<:general:1482638327243866253> **Emoji Renamed** | \`:${oldEmoji.name}:\` → \`:${newEmoji.name}:\` (\`${newEmoji.id}\`)`);
  });

  client.on(Events.InteractionCreate, async (interaction) => {
    try {
      if (interaction.isChatInputCommand()) {
        await handleSlashCommand(interaction);
      } else if (interaction.isStringSelectMenu()) {
        await handleSelectMenu(interaction);
      } else if (interaction.isButton()) {
        await handleButtonInteraction(interaction);
      }
    } catch (err) {
      console.error("[Bot] Interaction error:", err);
      if (interaction.isRepliable() && !interaction.replied && !interaction.deferred) {
        await interaction.reply({ content: "Something went wrong.", ephemeral: true }).catch(() => {});
      }
    }
  });

  client.on(Events.Error, (err) => console.error("[Bot] Client error:", err));
  await client.login(TOKEN);
}
