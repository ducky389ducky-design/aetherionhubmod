from __future__ import annotations

from datetime import datetime
import logging
import os
from pathlib import Path
import sys
from typing import Any

import discord
from discord import app_commands
from discord.ext import commands

from moderation import (
    ModerationFilter,
    WarningService,
    WarningStore,
    load_config,
    save_banned_words_override,
    strip_emojis,
)


def _load_env_file() -> None:
    """Load environment variables from .env using python-dotenv or a stdlib fallback."""
    try:
        from dotenv import load_dotenv

        load_dotenv()
        return
    except ImportError:
        pass

    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.is_file():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _configure_logging() -> logging.Logger:
    logging.basicConfig(
        level=logging.INFO,
        format="[%(asctime)s] [%(levelname)s] %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )
    return logging.getLogger("modbot")


LOGGER = _configure_logging()


class ModerationBot(commands.Bot):
    """Discord bot with automated emoji-safe chat moderation and public warnings."""

    def __init__(self, config: dict[str, Any]) -> None:
        intents = discord.Intents.default()
        intents.message_content = True

        super().__init__(command_prefix="!", intents=intents, help_command=None)
        self.config = config
        self.warning_store = WarningStore(config["warningsFilePath"])
        self.warning_service = WarningService(self.warning_store, config)
        self.moderation_filter = ModerationFilter(config)

    async def setup_hook(self) -> None:
        guild_id_raw = os.environ.get("DISCORD_GUILD_ID", "").strip()
        try:
            if guild_id_raw.isdigit():
                guild_obj = discord.Object(id=int(guild_id_raw))
                self.tree.copy_global_to(guild=guild_obj)
                synced = await self.tree.sync(guild=guild_obj)
                LOGGER.info(
                    "Synced %d slash command(s) to guild %s.", len(synced), guild_id_raw
                )
            else:
                synced = await self.tree.sync()
                LOGGER.info("Synced %d global slash command(s).", len(synced))
        except discord.DiscordException as exc:
            LOGGER.error("Failed to sync slash commands: %s", exc)

    async def on_ready(self) -> None:
        assert self.user is not None
        print(
            f"[ModBot] Logged in as {self.user} (ID: {self.user.id}) "
            f"across {len(self.guilds)} guild(s).",
            flush=True,
        )

    async def on_message(self, message: discord.Message) -> None:
        await self.handle_moderation_message(message, is_edit=False)

    async def on_message_edit(
        self, before: discord.Message, after: discord.Message
    ) -> None:
        if before.content == after.content:
            return
        await self.handle_moderation_message(after, is_edit=True)

    async def handle_moderation_message(
        self, message: discord.Message, *, is_edit: bool = False
    ) -> str:
        if (
            message.guild is None
            or message.author.bot
            or message.webhook_id is not None
            or message.is_system()
        ):
            return "ignored"

        if (
            self.config.get("exemptModerators", False)
            and isinstance(message.author, discord.Member)
            and message.author.guild_permissions.manage_messages
        ):
            return "ignored_moderator"

        result = self.moderation_filter.evaluate_message(
            message.content,
            guild_id=str(message.guild.id),
            user_id=str(message.author.id),
            is_edit=is_edit,
        )
        if not result.violated:
            return "clean"

        if self.config.get("deleteViolatingMessages", True):
            try:
                await message.delete()
            except discord.DiscordException as exc:
                LOGGER.warning(
                    "Could not delete violating message %s in #%s: %s",
                    message.id,
                    message.channel,
                    exc,
                )

        target_member = (
            message.author
            if isinstance(message.author, discord.Member)
            else message.guild.get_member(message.author.id)
        )

        await self.warning_service.issue_warning(
            guild=message.guild,
            channel=message.channel,
            target_user=message.author,
            target_member=target_member,
            moderator_user=self.user or message.author,
            reason=result.reason,
            rule=result.rule or "AUTO_MOD",
            is_auto_mod=True,
        )
        return "warned"


def register_commands(bot: ModerationBot) -> None:
    """Attach slash commands to the bot's app_commands tree."""

    @bot.tree.command(
        name="warn",
        description="Issue a warning to a user and post a public notice with the reason in chat.",
    )
    @app_commands.guild_only()
    @app_commands.default_permissions(moderate_members=True)
    @app_commands.describe(
        user="The server member to warn",
        reason="The reason for the warning (displayed publicly in the channel)",
        channel="Channel where the warning notice should be posted (defaults to current channel)",
    )
    async def warn_command(
        interaction: discord.Interaction,
        user: discord.Member,
        reason: app_commands.Range[str, 1, 500],
        channel: discord.TextChannel | discord.Thread | None = None,
    ) -> None:
        if interaction.guild is None:
            await interaction.response.send_message(
                "This command can only be used inside a server.",
                ephemeral=True,
            )
            return

        if user.bot:
            await interaction.response.send_message(
                "Bots cannot be issued moderation warnings.",
                ephemeral=True,
            )
            return

        target_channel = channel or interaction.channel
        if target_channel is None or not hasattr(target_channel, "send"):
            await interaction.response.send_message(
                "Could not resolve a valid text channel to post the warning notification.",
                ephemeral=True,
            )
            return

        await bot.warning_service.issue_warning(
            guild=interaction.guild,
            channel=target_channel,
            target_user=user,
            target_member=user,
            moderator_user=interaction.user,
            reason=reason,
            rule="MANUAL_WARN",
            is_auto_mod=False,
            interaction=interaction,
        )

    @bot.tree.command(
        name="warnings",
        description="View recorded moderation warnings for a server member.",
    )
    @app_commands.guild_only()
    @app_commands.default_permissions(moderate_members=True)
    @app_commands.describe(user="The member whose warnings to inspect")
    async def warnings_command(
        interaction: discord.Interaction,
        user: discord.Member,
    ) -> None:
        if interaction.guild is None:
            return

        entries = bot.warning_store.get_warnings(str(interaction.guild.id), str(user.id))
        if not entries:
            await interaction.response.send_message(
                f"{user.mention} currently has **0** recorded warnings.",
                ephemeral=True,
            )
            return

        recent = list(reversed(entries[-10:]))
        lines = []
        for entry in recent:
            ts = int(datetime.fromisoformat(entry["createdAt"]).timestamp())
            lines.append(
                f"• **`{entry['id']}`** (<t:{ts}:R>) — **{entry['rule']}** "
                f"in <#{entry['channelId']}>\n  Reason: {entry['reason']}"
            )

        embed = discord.Embed(
            title=f"Warnings for {user}",
            description="\n\n".join(lines),
            color=discord.Color.orange(),
        )
        embed.set_footer(text=f"Total recorded warnings: {len(entries)}")
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @bot.tree.command(
        name="clearwarnings",
        description="Clear all recorded moderation warnings for a server member.",
    )
    @app_commands.guild_only()
    @app_commands.default_permissions(moderate_members=True)
    @app_commands.describe(user="The member whose warnings should be cleared")
    async def clearwarnings_command(
        interaction: discord.Interaction,
        user: discord.Member,
    ) -> None:
        if interaction.guild is None:
            return

        cleared = bot.warning_store.clear_warnings(str(interaction.guild.id), str(user.id))
        msg = (
            f"Cleared **{cleared}** warning(s) for {user.mention}."
            if cleared > 0
            else f"{user.mention} had no warnings to clear."
        )
        await interaction.response.send_message(msg, ephemeral=True)

    modfilter_group = app_commands.Group(
        name="modfilter",
        description="Inspect, manage, and test the automated chat moderation filter.",
        guild_only=True,
        default_permissions=discord.Permissions(manage_guild=True),
    )

    @modfilter_group.command(
        name="status",
        description="Show current automated moderation filter settings.",
    )
    async def modfilter_status(interaction: discord.Interaction) -> None:
        cfg = bot.config
        caps = cfg.get("caps", {})
        spam = cfg.get("spam", {})
        rate = cfg.get("rateLimit", {})
        esc = cfg.get("escalation", {})

        embed = discord.Embed(
            title="Automated Chat Moderation Status",
            color=discord.Color.blurple(),
        )
        embed.add_field(
            name="Emoji Immunity",
            value="Enabled (Unicode & custom Discord emojis stripped)",
            inline=False,
        )
        embed.add_field(
            name="Banned Words Count",
            value=str(len(bot.moderation_filter.get_banned_words())),
            inline=True,
        )
        embed.add_field(
            name="Block Invites",
            value=str(bool(cfg.get("links", {}).get("blockDiscordInvites", True))),
            inline=True,
        )
        embed.add_field(
            name="Delete Violations",
            value=str(bool(cfg.get("deleteViolatingMessages", True))),
            inline=True,
        )
        embed.add_field(
            name="Caps Filter",
            value=(
                f"Enabled (>= {caps.get('minLength', 12)} letters, "
                f">= {round(float(caps.get('maxRatio', 0.75)) * 100)}% caps)"
                if caps.get("enabled", True)
                else "Disabled"
            ),
            inline=True,
        )
        embed.add_field(
            name="Spam Filter",
            value=(
                f"Enabled (>= {spam.get('maxRepeatedChars', 8)} chars / "
                f"{spam.get('maxRepeatedWords', 5)} words)"
                if spam.get("enabled", True)
                else "Disabled"
            ),
            inline=True,
        )
        embed.add_field(
            name="Rate Limit",
            value=(
                f"Enabled (> {rate.get('maxMessages', 5)} msgs / {rate.get('windowMs', 6000)}ms)"
                if rate.get("enabled", True)
                else "Disabled"
            ),
            inline=True,
        )
        embed.add_field(
            name="Timeout Escalation",
            value=(
                f"Every {esc.get('timeoutThreshold', 3)} warnings "
                f"({esc.get('timeoutDurationMinutes', 10)}m)"
                if esc.get("enabled", True)
                else "Disabled"
            ),
            inline=True,
        )
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @modfilter_group.command(
        name="addword",
        description="Add a word or phrase to the banned-words list.",
    )
    @app_commands.describe(word="Word or phrase to ban")
    async def modfilter_addword(
        interaction: discord.Interaction,
        word: app_commands.Range[str, 1, 100],
    ) -> None:
        normalized = word.strip().lower()
        if not bot.moderation_filter.add_banned_word(normalized):
            await interaction.response.send_message(
                f"`{normalized}` is already in the banned-words list or invalid.",
                ephemeral=True,
            )
            return

        save_banned_words_override(
            bot.moderation_filter.get_banned_words(),
            bot.config.get("overridesPath"),
        )
        await interaction.response.send_message(
            f"Added `{normalized}` to the banned-words filter.",
            ephemeral=True,
        )

    @modfilter_group.command(
        name="removeword",
        description="Remove a word or phrase from the banned-words list.",
    )
    @app_commands.describe(word="Word or phrase to unban")
    async def modfilter_removeword(
        interaction: discord.Interaction,
        word: app_commands.Range[str, 1, 100],
    ) -> None:
        normalized = word.strip().lower()
        if not bot.moderation_filter.remove_banned_word(normalized):
            await interaction.response.send_message(
                f"`{normalized}` was not found in the banned-words list.",
                ephemeral=True,
            )
            return

        save_banned_words_override(
            bot.moderation_filter.get_banned_words(),
            bot.config.get("overridesPath"),
        )
        await interaction.response.send_message(
            f"Removed `{normalized}` from the banned-words filter.",
            ephemeral=True,
        )

    @modfilter_group.command(
        name="test",
        description="Dry-run a sample message against the emoji-safe moderation filter.",
    )
    @app_commands.describe(message="Sample chat text to evaluate")
    async def modfilter_test(
        interaction: discord.Interaction,
        message: app_commands.Range[str, 1, 1000],
    ) -> None:
        sanitized = strip_emojis(message)
        result = bot.moderation_filter.evaluate_message(
            message,
            guild_id=str(interaction.guild_id or "dryrun"),
            user_id="modfilter-dryrun",
            is_edit=True,
        )

        embed = discord.Embed(
            title="Moderation Filter Dry-Run",
            color=discord.Color.red() if result.violated else discord.Color.green(),
        )
        embed.add_field(
            name="Sanitized Text (Emojis Ignored)",
            value=f"`{sanitized}`" if sanitized else "*(empty — emojis only)*",
            inline=False,
        )
        embed.add_field(
            name="Verdict",
            value=f"Flagged ({result.rule})" if result.violated else "Clean (No Violation)",
            inline=True,
        )
        embed.add_field(
            name="Reason",
            value=result.reason or "None",
            inline=True,
        )
        await interaction.response.send_message(embed=embed, ephemeral=True)

    bot.tree.add_command(modfilter_group)

    @bot.tree.error
    async def on_app_command_error(
        interaction: discord.Interaction,
        error: app_commands.AppCommandError,
    ) -> None:
        LOGGER.error("Slash command error: %s", error)
        msg = "You do not have permission or an error occurred running this command."
        if interaction.response.is_done():
            await interaction.followup.send(msg, ephemeral=True)
        else:
            await interaction.response.send_message(msg, ephemeral=True)


def create_bot(config: dict[str, Any] | None = None) -> ModerationBot:
    """Create and configure the ModerationBot instance with slash commands registered."""
    resolved_config = config if config is not None else load_config()
    bot = ModerationBot(resolved_config)
    register_commands(bot)
    return bot


def main() -> None:
    _load_env_file()
    token = (
        os.environ.get("DISCORD_TOKEN")
        or os.environ.get("BOT_TOKEN")
        or os.environ.get("TOKEN")
        or ""
    ).strip()

    if not token or token == "your_bot_token_here":
        print(
            "[ModBot] Error: DISCORD_TOKEN (or BOT_TOKEN) is not set. "
            "Set it in Bothost.ru environment variables or in a .env file.",
            file=sys.stderr,
            flush=True,
        )
        sys.exit(1)

    bot = create_bot()
    bot.run(token, log_handler=None)


if __name__ == "__main__":
    main()
