from __future__ import annotations

import asyncio
import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Mapping
from urllib.parse import urlsplit
import uuid

import discord
from discord import app_commands
from discord.ext import commands

try:
    import emoji as _emoji_pkg
except ImportError:  # pragma: no cover - fallback when emoji package is absent
    _emoji_pkg = None


PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config.json"


def _resolve_data_dir(env_map: Mapping[str, str] | None = None) -> Path:
    source = os.environ if env_map is None else env_map
    raw_dir = (source.get("DATA_DIR") or "").strip()
    if raw_dir:
        path = Path(raw_dir)
        return path if path.is_absolute() else (PROJECT_ROOT / path)
    return PROJECT_ROOT / "data"


DEFAULT_CONFIG: dict[str, Any] = {
    "deleteViolatingMessages": True,
    "exemptModerators": False,
    "bannedWords": [
        "badword",
        "profanity",
        "slurplaceholder",
        "scamlink",
        "shit",
        "fuck",
        "bitch",
        "asshole",
        "bastard",
        "dick",
    ],
    "links": {
        "enabled": True,
        "blockDiscordInvites": True,
        "allowlistOnly": True,
        "allowedDomains": [
            "youtube.com",
            "youtu.be",
            "youtube-nocookie.com",
            "ytimg.com",
            "tiktok.com",
            "tiktokv.com",
            "discord.com",
            "discordapp.com",
            "discordapp.net",
            "tenor.com",
            "giphy.com",
            "imgur.com",
            "google.com",
            "wikipedia.org",
            "github.com",
            "reddit.com",
            "redd.it",
            "twitch.tv",
            "spotify.com",
            "steampowered.com",
            "steamcommunity.com",
        ],
        "blockedDomains": [
            "free-nitro-scam.example",
            "grabify.link",
        ],
    },
    "caps": {
        "enabled": True,
        "minLength": 12,
        "maxRatio": 0.75,
    },
    "spam": {
        "enabled": True,
        "maxRepeatedChars": 8,
        "maxRepeatedWords": 5,
    },
    "mentions": {
        "enabled": True,
        "maxMentions": 5,
    },
    "rateLimit": {
        "enabled": True,
        "maxMessages": 5,
        "windowMs": 6000,
    },
    "escalation": {
        "enabled": True,
        "timeoutThreshold": 3,
        "timeoutDurationMinutes": 10,
    },
    "tickets": {
        "enabled": True,
        "categoryIds": [
            "1562157912443584624",
        ],
        "channelPrefix": "ticket-",
        "purchasePrefix": "purchase-",
        "supportPrefix": "support-",
        "renameSupportChannel": False,
        "initialDelaySeconds": 1.0,
        "buyPingUsers": [
            "furnaced_to_death",
            "zks8",
        ],
        "supportPingUsers": [],
        "supportPingRoles": [],
    },
}


# ---------------------------------------------------------------------------
# Environment & Configuration Helpers
# ---------------------------------------------------------------------------


def _load_env_file() -> None:
    """Load environment variables from .env using python-dotenv or a stdlib fallback."""
    try:
        from dotenv import load_dotenv

        load_dotenv()
        return
    except ImportError:
        pass

    env_path = PROJECT_ROOT / ".env"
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


def _parse_bool_env(value: str | None) -> bool | None:
    if value is None:
        return None
    normalized = value.strip().lower()
    if normalized in {"true", "1", "yes", "on"}:
        return True
    if normalized in {"false", "0", "no", "off"}:
        return False
    return None


def _read_json_if_exists(file_path: Path | str | None) -> dict[str, Any] | None:
    if not file_path:
        return None
    path = Path(file_path)
    if not path.is_file():
        return None
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return None
    data = json.loads(raw)
    return data if isinstance(data, dict) else None


def load_config(
    config_path: Path | str | None = DEFAULT_CONFIG_PATH,
    overrides_path: Path | str | bool | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Load moderation configuration from built-in defaults, config.json, overrides, and env."""
    env_map = os.environ if env is None else env
    data_dir = _resolve_data_dir(env_map)
    if overrides_path is False:
        resolved_overrides: Path | None = None
    elif overrides_path is not None:
        resolved_overrides = Path(overrides_path)
    else:
        resolved_overrides = data_dir / "moderation_overrides.json"

    base = copy.deepcopy(DEFAULT_CONFIG)

    file_cfg = _read_json_if_exists(config_path)
    if file_cfg:
        for key, value in file_cfg.items():
            if isinstance(value, dict) and isinstance(base.get(key), dict):
                base[key].update(value)
            else:
                base[key] = value

    overrides = _read_json_if_exists(resolved_overrides)
    if overrides:
        for key, value in overrides.items():
            if isinstance(value, dict) and isinstance(base.get(key), dict):
                base[key].update(value)
            else:
                base[key] = value

    exempt_env = _parse_bool_env(env_map.get("EXEMPT_MODERATORS"))
    if exempt_env is not None:
        base["exemptModerators"] = exempt_env

    delete_env = _parse_bool_env(env_map.get("DELETE_VIOLATING_MESSAGES"))
    if delete_env is not None:
        base["deleteViolatingMessages"] = delete_env

    warnings_env = env_map.get("WARNINGS_FILE_PATH")
    if warnings_env and warnings_env.strip():
        resolved_warnings = Path(warnings_env.strip())
        if not resolved_warnings.is_absolute():
            resolved_warnings = PROJECT_ROOT / resolved_warnings
        base["warningsFilePath"] = str(resolved_warnings)
    else:
        base["warningsFilePath"] = str(data_dir / "warnings.json")

    base["overridesPath"] = str(resolved_overrides) if resolved_overrides is not None else None
    return base


def _normalize_domain(value: str | None) -> str:
    """Normalize a user-supplied domain or URL into a bare lowercase hostname."""
    if not isinstance(value, str):
        return ""
    raw = value.strip().lower()
    if not raw:
        return ""
    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urlsplit(candidate)
    host = (parsed.hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def save_moderation_overrides(
    *,
    banned_words: list[str] | None = None,
    allowed_domains: list[str] | None = None,
    tickets_updates: dict[str, Any] | None = None,
    overrides_path: Path | str | None = None,
) -> dict[str, Any]:
    """Persist runtime moderation overrides to moderation_overrides.json."""
    target = (
        Path(overrides_path)
        if overrides_path
        else (_resolve_data_dir() / "moderation_overrides.json")
    )
    existing = _read_json_if_exists(target) or {}

    if banned_words is not None:
        existing["bannedWords"] = sorted(
            {
                w.strip().lower()
                for w in banned_words
                if isinstance(w, str) and w.strip()
            }
        )

    if allowed_domains is not None:
        links_override = existing.get("links")
        if not isinstance(links_override, dict):
            links_override = {}
        links_override["allowedDomains"] = sorted(
            {
                dom
                for dom in (_normalize_domain(d) for d in allowed_domains)
                if dom
            }
        )
        existing["links"] = links_override

    if tickets_updates is not None:
        tickets_override = existing.get("tickets")
        if not isinstance(tickets_override, dict):
            tickets_override = {}
        tickets_override.update(tickets_updates)
        existing["tickets"] = tickets_override

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return existing


def save_banned_words_override(
    banned_words: list[str],
    overrides_path: Path | str | None = None,
) -> list[str]:
    """Persist runtime banned-word updates to moderation_overrides.json."""
    updated = save_moderation_overrides(
        banned_words=banned_words,
        overrides_path=overrides_path,
    )
    return list(updated.get("bannedWords", []))


# ---------------------------------------------------------------------------
# Emoji Sanitizer (Ignores Standard Unicode & Custom Discord Server Emojis)
# ---------------------------------------------------------------------------

# Custom Discord server emojis: static <:name:id> and animated <a:name:id>.
# Leaves <@id>, <@!id>, <@&id>, <#id>, </cmd:id>, <t:ts:style>, and <https://...> intact.
CUSTOM_DISCORD_EMOJI_RE = re.compile(r"<a?:[A-Za-z0-9_]{1,64}:\d{1,25}>")

# Subdivision tag flag sequences (e.g., England/Scotland/Wales).
TAG_FLAG_RE = re.compile(r"\U0001F3F4[\U000E0020-\U000E007E]+\U000E007F")

# Keycap emoji sequences (0-9, #, * followed by optional FE0F and combining enclosing keycap).
KEYCAP_EMOJI_RE = re.compile(r"[0-9#*]\uFE0F?\u20E3")

# Qualified symbol emojis (copyright/trademark/info/arrows/double-exclamation with FE0F).
QUALIFIED_SYMBOL_EMOJI_RE = re.compile(
    r"[\u00A9\u00AE\u203C\u2049\u2122\u2139\u2194-\u21AA\u24C2]\uFE0F"
)

# Supplemental Unicode emoji ranges (covers pictographs, flags, dingbats, misc symbols).
UNICODE_EMOJI_FALLBACK_RE = re.compile(
    r"[\U0001F1E6-\U0001F1FF\U0001F300-\U0001FAFF"
    r"\u2600-\u27BF\u231A-\u231B\u23E9-\u23F3\u23F8-\u23FA"
    r"\u25AA-\u25AB\u25B6\u25C0\u25FB-\u25FE\u2934-\u2935"
    r"\u2B05-\u2B07\u2B1B-\u2B1C\u2B50\u2B55\u3030\u303D\u3297\u3299"
    r"\U0001F004\U0001F0CF\U0001F170-\U0001F171\U0001F17E-\U0001F17F"
    r"\U0001F18E\U0001F191-\U0001F19A\U0001F201-\U0001F202"
    r"\U0001F21A\U0001F22F\U0001F232-\U0001F23A\U0001F250-\U0001F251]+"
    r"[\uFE0E\uFE0F\U0001F3FB-\U0001F3FF\u200D]*"
)

STRAY_JOINER_OR_MODIFIER_RE = re.compile(r"[\uFE0E\uFE0F\u200D\U0001F3FB-\U0001F3FF]+")
HORIZONTAL_SPACE_RE = re.compile(r"[ \t]+")
NEWLINE_SPACE_RE = re.compile(r"[ \t]*\n[ \t]*")


def strip_emojis(text: str | None) -> str:
    """Strip standard Unicode emojis and custom Discord server emojis from text.

    Replaces matched emojis with a single space so adjacent innocent tokens
    (e.g., "he😂ll") do not merge into an accidental banned-word match.
    """
    if not isinstance(text, str) or not text:
        return ""

    cleaned = CUSTOM_DISCORD_EMOJI_RE.sub(" ", text)
    if _emoji_pkg is not None:
        cleaned = _emoji_pkg.replace_emoji(cleaned, replace=" ")

    cleaned = TAG_FLAG_RE.sub(" ", cleaned)
    cleaned = KEYCAP_EMOJI_RE.sub(" ", cleaned)
    cleaned = QUALIFIED_SYMBOL_EMOJI_RE.sub(" ", cleaned)
    cleaned = UNICODE_EMOJI_FALLBACK_RE.sub(" ", cleaned)
    cleaned = STRAY_JOINER_OR_MODIFIER_RE.sub(" ", cleaned)
    cleaned = HORIZONTAL_SPACE_RE.sub(" ", cleaned)
    cleaned = NEWLINE_SPACE_RE.sub("\n", cleaned)
    return cleaned.strip()


def contains_only_emojis_or_whitespace(text: str | None) -> bool:
    """Return True when text contains only Unicode emojis, custom emojis, or whitespace."""
    return len(strip_emojis(text)) == 0


# ---------------------------------------------------------------------------
# Rate Limiter & Automated Moderation Filter
# ---------------------------------------------------------------------------


class RateLimiter:
    """Sliding-window per-guild, per-user rate limiter for chat flood detection."""

    def __init__(self) -> None:
        self._buckets: dict[tuple[str, str], list[int]] = {}

    def record_and_check(
        self,
        guild_id: str,
        user_id: str,
        now_ms: int,
        *,
        max_messages: int,
        window_ms: int,
    ) -> tuple[bool, int]:
        """Record a message timestamp and return (exceeded, count)."""
        key = (guild_id, user_id)
        cutoff = now_ms - window_ms
        active = [ts for ts in self._buckets.get(key, []) if ts > cutoff]
        active.append(now_ms)

        if len(active) > max_messages:
            self._buckets.pop(key, None)
            return True, len(active)

        self._buckets[key] = active
        return False, len(active)

    def reset(self, guild_id: str, user_id: str) -> None:
        self._buckets.pop((guild_id, user_id), None)

    def prune_all(self, now_ms: int, window_ms: int) -> None:
        cutoff = now_ms - window_ms
        stale_keys = [
            key
            for key, timestamps in self._buckets.items()
            if not any(ts > cutoff for ts in timestamps)
        ]
        for key in stale_keys:
            self._buckets.pop(key, None)
        for key, timestamps in self._buckets.items():
            self._buckets[key] = [ts for ts in timestamps if ts > cutoff]


LEET_TRANS = str.maketrans(
    {
        "@": "a",
        "$": "s",
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "!": "i",
    }
)

DISCORD_INVITE_RE = re.compile(
    r"(?:https?://)?(?:www\.)?(?:discord\.gg|discord(?:app)?\.com/invite)/[A-Za-z0-9-]+",
    re.IGNORECASE,
)
EXPLICIT_URL_RE = re.compile(r"https?://[^\s<>)\]\"]+", re.IGNORECASE)
SCHEMELESS_URL_RE = re.compile(
    r"(?<![\w@/.-])"
    r"(?P<domain>"
    r"www\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
    r"|(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?P<tld>[A-Za-z]{2,24})"
    r")"
    r"(?P<path>(?:/|\?|\#)[^\s<>)\]\"]*)?"
    r"(?![\w-])",
    re.IGNORECASE,
)
COMMON_WEB_TLDS = frozenset(
    {
        "com",
        "net",
        "org",
        "edu",
        "gov",
        "io",
        "co",
        "me",
        "tv",
        "gg",
        "be",
        "ru",
        "su",
        "ua",
        "by",
        "kz",
        "uk",
        "de",
        "fr",
        "es",
        "it",
        "nl",
        "pl",
        "us",
        "ca",
        "au",
        "jp",
        "kr",
        "cn",
        "in",
        "br",
        "info",
        "biz",
        "xyz",
        "site",
        "online",
        "top",
        "club",
        "shop",
        "store",
        "app",
        "dev",
        "ai",
        "link",
        "click",
        "live",
        "pro",
        "cc",
        "ws",
        "to",
        "ly",
        "gl",
        "vc",
        "fm",
        "im",
        "mobi",
        "name",
        "tech",
        "space",
        "fun",
        "lol",
        "wtf",
        "icu",
        "vip",
        "win",
        "bet",
        "porn",
        "xxx",
    }
)
DISCORD_SYNTAX_TAG_RE = re.compile(r"<@[!&]?\d+>|<#\d+>|<\s*/[A-Za-z0-9_-]+:\d+>")
MENTION_TAG_RE = re.compile(r"<@[!&]?\d+>")
BROADCAST_MENTION_RE = re.compile(r"(?<!\w)@(?:everyone|here)(?!\w)", re.IGNORECASE)
LEET_TOKEN_RE = re.compile(r"[\w@$!]+", re.UNICODE)


def _domain_matches(hostname: str, domain: str) -> bool:
    host = hostname.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    target = _normalize_domain(domain)
    if not target:
        return False
    return host == target or host.endswith(f".{target}")


def _is_schemeless_link(match: re.Match[str]) -> bool:
    domain = match.group("domain").lower()
    tld = (match.group("tld") or "").lower()
    has_path = bool(match.group("path"))
    return domain.startswith("www.") or has_path or tld in COMMON_WEB_TLDS


def _extract_link_hostnames(text: str) -> list[str]:
    """Extract all URL hostnames from explicit (http/https) and schemeless links."""
    hostnames: list[str] = []

    def _mask_explicit(match: re.Match[str]) -> str:
        raw_url = match.group(0).rstrip(".,;:!?")
        try:
            parsed = urlsplit(raw_url)
            host = (parsed.hostname or "").lower().rstrip(".")
        except ValueError:
            host = ""
        if host:
            hostnames.append(host)
        return " "

    remainder = EXPLICIT_URL_RE.sub(_mask_explicit, text)

    for match in SCHEMELESS_URL_RE.finditer(remainder):
        if not _is_schemeless_link(match):
            continue
        domain = match.group("domain").lower().rstrip(".")
        if domain:
            hostnames.append(domain)

    return hostnames


def _strip_links(text: str) -> str:
    """Remove detected links from prose before checking caps or character repetition."""
    no_explicit = EXPLICIT_URL_RE.sub(" ", text)
    return SCHEMELESS_URL_RE.sub(
        lambda m: " " if _is_schemeless_link(m) else m.group(0),
        no_explicit,
    )


@dataclass(frozen=True)
class FilterResult:
    violated: bool
    rule: str | None
    reason: str | None
    sanitized_content: str


class ModerationFilter:
    """Automated chat moderation filter that ignores all standard and custom emojis."""

    def __init__(self, config: dict[str, Any], rate_limiter: RateLimiter | None = None) -> None:
        self.config = config
        self.rate_limiter = rate_limiter or RateLimiter()
        self._single_words: set[str] = set()
        self._phrase_matchers: list[re.Pattern[str]] = []
        self.set_banned_words(config.get("bannedWords", []))

    def set_banned_words(self, words: list[str]) -> None:
        cleaned = sorted(
            {
                w.strip().lower()
                for w in words
                if isinstance(w, str) and w.strip()
            }
        )
        self.config["bannedWords"] = cleaned
        self._single_words = set()
        self._phrase_matchers = []

        for entry in cleaned:
            if not re.search(r"\s", entry):
                self._single_words.add(entry)
            escaped_parts = [re.escape(part) for part in entry.split()]
            pattern = r"\s+".join(escaped_parts)
            self._phrase_matchers.append(
                re.compile(rf"(?<!\w){pattern}(?!\w)", re.IGNORECASE | re.UNICODE)
            )

    def add_banned_word(self, word: str) -> bool:
        normalized = word.strip().lower() if isinstance(word, str) else ""
        if not normalized or normalized in self.config.get("bannedWords", []):
            return False
        self.set_banned_words([*self.config.get("bannedWords", []), normalized])
        return True

    def remove_banned_word(self, word: str) -> bool:
        normalized = word.strip().lower() if isinstance(word, str) else ""
        current = self.config.get("bannedWords", [])
        if not normalized or normalized not in current:
            return False
        self.set_banned_words([w for w in current if w != normalized])
        return True

    def get_banned_words(self) -> list[str]:
        return list(self.config.get("bannedWords", []))

    def get_allowed_domains(self) -> list[str]:
        return list(self.config.get("links", {}).get("allowedDomains", []))

    def add_allowed_domain(self, domain: str) -> str | None:
        normalized = _normalize_domain(domain)
        if not normalized or "." not in normalized:
            return None
        links_cfg = self.config.setdefault("links", {})
        current = list(links_cfg.get("allowedDomains", []))
        normalized_set = {_normalize_domain(d) for d in current}
        if normalized in normalized_set:
            return None
        current.append(normalized)
        links_cfg["allowedDomains"] = sorted({_normalize_domain(d) for d in current if _normalize_domain(d)})
        return normalized

    def remove_allowed_domain(self, domain: str) -> str | None:
        normalized = _normalize_domain(domain)
        if not normalized:
            return None
        links_cfg = self.config.setdefault("links", {})
        current = list(links_cfg.get("allowedDomains", []))
        updated = [d for d in current if _normalize_domain(d) != normalized]
        if len(updated) == len(current):
            return None
        links_cfg["allowedDomains"] = updated
        return normalized

    def evaluate_message(
        self,
        content: str | None,
        *,
        guild_id: str = "global",
        user_id: str = "unknown",
        is_edit: bool = False,
        now_ms: int | None = None,
    ) -> FilterResult:
        """Evaluate a chat message after stripping Unicode and custom Discord emojis."""
        sanitized = strip_emojis(content or "")
        timestamp_ms = int(time.time() * 1000) if now_ms is None else now_ms

        # 1. Mass mentions check
        mentions_cfg = self.config.get("mentions", {})
        if mentions_cfg.get("enabled", True):
            tag_count = len(MENTION_TAG_RE.findall(sanitized))
            broadcast_count = len(BROADCAST_MENTION_RE.findall(sanitized))
            total_mentions = tag_count + broadcast_count
            max_mentions = int(mentions_cfg.get("maxMentions", 5))
            if total_mentions > max_mentions:
                return FilterResult(
                    violated=True,
                    rule="MASS_MENTIONS",
                    reason=(
                        f"Exceeded the maximum allowed mentions "
                        f"({total_mentions}/{max_mentions}) in a single message."
                    ),
                    sanitized_content=sanitized,
                )

        # Emoji-only messages never trigger moderation rules or rate limits
        if not sanitized:
            return FilterResult(
                violated=False,
                rule=None,
                reason=None,
                sanitized_content="",
            )

        # 2. Banned words & phrases (plus leetspeak evasion detection)
        if self._has_banned_word(sanitized):
            return FilterResult(
                violated=True,
                rule="BANNED_WORD",
                reason="Used prohibited language in chat.",
                sanitized_content=sanitized,
            )

        # 3. Unauthorized Discord invites & blocked domains
        link_violation = self._check_links(sanitized)
        if link_violation is not None:
            rule, reason = link_violation
            return FilterResult(
                violated=True,
                rule=rule,
                reason=reason,
                sanitized_content=sanitized,
            )

        # Strip Discord syntax tags and detected links before checking caps or repetition
        plain_prose = DISCORD_SYNTAX_TAG_RE.sub(" ", sanitized)
        plain_prose = _strip_links(plain_prose)
        plain_prose = " ".join(plain_prose.split())

        # 4. Excessive capital letters
        caps_cfg = self.config.get("caps", {})
        if caps_cfg.get("enabled", True) and plain_prose:
            upper_count = sum(1 for ch in plain_prose if ch.isupper())
            lower_count = sum(1 for ch in plain_prose if ch.islower())
            total_letters = upper_count + lower_count
            min_length = int(caps_cfg.get("minLength", 12))
            max_ratio = float(caps_cfg.get("maxRatio", 0.75))

            if total_letters >= min_length and (upper_count / total_letters) >= max_ratio:
                return FilterResult(
                    violated=True,
                    rule="EXCESSIVE_CAPS",
                    reason="Used excessive capital letters (shouting) in chat.",
                    sanitized_content=sanitized,
                )

        # 5. Repetitive character or word spam
        spam_cfg = self.config.get("spam", {})
        if spam_cfg.get("enabled", True) and plain_prose:
            max_repeated_chars = max(2, int(spam_cfg.get("maxRepeatedChars", 8)))
            max_repeated_words = max(2, int(spam_cfg.get("maxRepeatedWords", 5)))
            repeated_char_re = re.compile(rf"(\S)\1{{{max_repeated_chars - 1},}}")
            repeated_word_re = re.compile(
                rf"(?<!\w)(\w+)(?:\s+\1){{{max_repeated_words - 1},}}(?!\w)",
                re.IGNORECASE | re.UNICODE,
            )

            if repeated_char_re.search(plain_prose) or repeated_word_re.search(plain_prose):
                return FilterResult(
                    violated=True,
                    rule="CHARACTER_SPAM",
                    reason="Sent repetitive character or word spam in chat.",
                    sanitized_content=sanitized,
                )

        # 6. Rapid message flood rate-limiting (new messages only)
        rate_cfg = self.config.get("rateLimit", {})
        if not is_edit and rate_cfg.get("enabled", True):
            exceeded, _ = self.rate_limiter.record_and_check(
                guild_id,
                user_id,
                timestamp_ms,
                max_messages=int(rate_cfg.get("maxMessages", 5)),
                window_ms=int(rate_cfg.get("windowMs", 6000)),
            )
            if exceeded:
                return FilterResult(
                    violated=True,
                    rule="MESSAGE_FLOOD",
                    reason="Sent messages too rapidly (chat flooding).",
                    sanitized_content=sanitized,
                )

        return FilterResult(
            violated=False,
            rule=None,
            reason=None,
            sanitized_content=sanitized,
        )

    def _has_banned_word(self, sanitized: str) -> bool:
        for matcher in self._phrase_matchers:
            if matcher.search(sanitized):
                return True

        if not self._single_words:
            return False

        for raw_token in LEET_TOKEN_RE.findall(sanitized):
            if not any(ch.isalpha() for ch in raw_token):
                continue
            normalized = raw_token.lower().translate(LEET_TRANS)
            trimmed = raw_token.strip("!").lower().translate(LEET_TRANS)
            if normalized in self._single_words or trimmed in self._single_words:
                return True

        return False

    def _check_links(self, sanitized: str) -> tuple[str, str] | None:
        links_cfg = self.config.get("links", {})
        if not links_cfg.get("enabled", True):
            return None

        if links_cfg.get("blockDiscordInvites", True) and DISCORD_INVITE_RE.search(sanitized):
            return ("INVITE_LINK", "Posted an unauthorized Discord server invite link.")

        blocked_domains = links_cfg.get("blockedDomains", [])
        allowed_domains = links_cfg.get("allowedDomains", [])
        allowlist_only = bool(links_cfg.get("allowlistOnly", True))

        for hostname in _extract_link_hostnames(sanitized):
            if any(_domain_matches(hostname, blocked) for blocked in blocked_domains):
                return ("BLOCKED_LINK", "Posted a prohibited or suspicious link.")

            is_allowed = any(_domain_matches(hostname, allowed) for allowed in allowed_domains)
            if allowlist_only and not is_allowed:
                return (
                    "UNTRUSTED_LINK",
                    "Posted an untrusted link. Only YouTube, TikTok, and trusted websites are allowed.",
                )

        return None


# ---------------------------------------------------------------------------
# Warning Persistence & Public Channel Notification Service
# ---------------------------------------------------------------------------

COLOR_WARNING = discord.Color.orange()
COLOR_ESCALATION = discord.Color.red()


class WarningStore:
    """JSON-backed persistence store for user moderation warnings, scoped by guild and user."""

    def __init__(self, file_path: Path | str) -> None:
        self.file_path = Path(file_path)
        self.data: dict[str, Any] = self._load()

    def add_warning(
        self,
        *,
        guild_id: str,
        user_id: str,
        channel_id: str,
        moderator_id: str,
        reason: str,
        rule: str = "MANUAL_WARN",
    ) -> tuple[dict[str, Any], int]:
        guilds = self.data.setdefault("guilds", {})
        users = guilds.setdefault(str(guild_id), {})
        entries = users.setdefault(str(user_id), [])

        warning = {
            "id": uuid.uuid4().hex[:8],
            "guildId": str(guild_id),
            "userId": str(user_id),
            "channelId": str(channel_id),
            "moderatorId": str(moderator_id),
            "reason": reason,
            "rule": rule,
            "createdAt": datetime.now(timezone.utc).isoformat(),
        }
        entries.append(warning)
        self._save()
        return warning, len(entries)

    def get_warnings(self, guild_id: str, user_id: str) -> list[dict[str, Any]]:
        return list(self.data.get("guilds", {}).get(str(guild_id), {}).get(str(user_id), []))

    def clear_warnings(self, guild_id: str, user_id: str) -> int:
        guild_users = self.data.get("guilds", {}).get(str(guild_id))
        if not guild_users or str(user_id) not in guild_users:
            return 0
        count = len(guild_users[str(user_id)])
        del guild_users[str(user_id)]
        if not guild_users:
            del self.data["guilds"][str(guild_id)]
        self._save()
        return count

    def _load(self) -> dict[str, Any]:
        if not self.file_path.is_file():
            return {"guilds": {}}
        raw = self.file_path.read_text(encoding="utf-8").strip()
        if not raw:
            return {"guilds": {}}
        parsed = json.loads(raw)
        guilds = parsed.get("guilds")
        return {"guilds": guilds if isinstance(guilds, dict) else {}}

    def _save(self) -> None:
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        self.file_path.write_text(
            json.dumps(self.data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )


class WarningService:
    """Issues warnings, handles timeout escalation, and posts public channel notifications."""

    def __init__(self, warning_store: WarningStore, config: dict[str, Any]) -> None:
        self.warning_store = warning_store
        self.config = config

    def build_public_warning_message(
        self,
        *,
        warning: dict[str, Any],
        target_user: Any,
        moderator_user: Any,
        total_warnings: int,
        is_auto_mod: bool,
        escalation_action: str | None = None,
    ) -> dict[str, Any]:
        """Build a public (non-ephemeral) message payload displaying the warning reason."""
        user_id = str(target_user.id)
        mod_id = str(getattr(moderator_user, "id", "automod"))
        channel_id = str(warning["channelId"])
        created_at = datetime.fromisoformat(warning["createdAt"])

        embed = discord.Embed(
            title="⚠️ Moderation Warning",
            description=f"<@{user_id}> received a warning in <#{channel_id}>.",
            color=COLOR_ESCALATION if escalation_action else COLOR_WARNING,
            timestamp=created_at,
        )
        embed.add_field(
            name="Warned User",
            value=f"<@{user_id}> ({target_user})",
            inline=True,
        )
        embed.add_field(
            name="Active Warnings",
            value=str(total_warnings),
            inline=True,
        )
        embed.add_field(
            name="Issued By",
            value="Automated Moderator" if is_auto_mod else f"<@{mod_id}>",
            inline=True,
        )
        embed.add_field(
            name="Reason",
            value=warning["reason"],
            inline=False,
        )
        if is_auto_mod and warning.get("rule"):
            embed.add_field(
                name="Rule Triggered",
                value=str(warning["rule"]),
                inline=True,
            )
        if escalation_action:
            embed.add_field(
                name="Escalation Action",
                value=escalation_action,
                inline=False,
            )
        embed.set_footer(text=f"Warning ID: {warning['id']}")

        return {
            "content": (
                f"⚠️ **Moderation Warning** — <@{user_id}> has been issued a warning.\n"
                f"**Reason:** {warning['reason']}"
            ),
            "embed": embed,
            "allowed_mentions": discord.AllowedMentions(
                everyone=False,
                roles=False,
                users=[discord.Object(id=int(user_id))],
            ),
        }

    async def issue_warning(
        self,
        *,
        guild: Any,
        channel: Any,
        target_user: Any,
        target_member: Any = None,
        moderator_user: Any,
        reason: str | None,
        rule: str = "MANUAL_WARN",
        is_auto_mod: bool = False,
        interaction: Any = None,
    ) -> dict[str, Any]:
        """Persist warning, apply optional timeout escalation, and notify the channel publicly."""
        clean_reason = (
            reason.strip()
            if isinstance(reason, str) and reason.strip()
            else "Violation of server chat rules."
        )

        warning, total_warnings = self.warning_store.add_warning(
            guild_id=str(guild.id),
            user_id=str(target_user.id),
            channel_id=str(channel.id),
            moderator_id=str(getattr(moderator_user, "id", "automod")),
            reason=clean_reason,
            rule=rule,
        )

        escalation_action: str | None = None
        escalation_cfg = self.config.get("escalation", {})
        threshold = int(escalation_cfg.get("timeoutThreshold", 3))
        duration_minutes = int(escalation_cfg.get("timeoutDurationMinutes", 10))

        if (
            escalation_cfg.get("enabled", True)
            and threshold > 0
            and total_warnings >= threshold
            and total_warnings % threshold == 0
            and target_member is not None
            and hasattr(target_member, "timeout")
        ):
            try:
                await target_member.timeout(
                    timedelta(minutes=duration_minutes),
                    reason=f"Reached {total_warnings} warnings: {clean_reason}",
                )
                escalation_action = (
                    f"User timed out for {duration_minutes} minute(s) "
                    f"(reached {total_warnings} warnings)."
                )
            except discord.DiscordException:
                pass

        payload = self.build_public_warning_message(
            warning=warning,
            target_user=target_user,
            moderator_user=moderator_user,
            total_warnings=total_warnings,
            is_auto_mod=is_auto_mod,
            escalation_action=escalation_action,
        )

        if interaction is not None and interaction.channel_id == channel.id:
            await interaction.response.send_message(
                content=payload["content"],
                embed=payload["embed"],
                allowed_mentions=payload["allowed_mentions"],
                ephemeral=False,
            )
        else:
            await channel.send(
                content=payload["content"],
                embed=payload["embed"],
                allowed_mentions=payload["allowed_mentions"],
            )
            if interaction is not None:
                await interaction.response.send_message(
                    f"Issued public warning to <@{target_user.id}> in <#{channel.id}>. "
                    f"Reason: {clean_reason}",
                    ephemeral=True,
                )

        return {
            "warning": warning,
            "total_warnings": total_warnings,
            "escalation_action": escalation_action,
            "payload": payload,
        }


# ---------------------------------------------------------------------------
# Ticket System (ticket-#### Auto-Prompt, Buy Rename & Staff Pings, Support)
# ---------------------------------------------------------------------------


def get_configured_ticket_category_ids(tickets_cfg: dict[str, Any]) -> set[str]:
    """Return all configured Discord category IDs where new channels trigger tickets."""
    ids: set[str] = set()
    raw_list = tickets_cfg.get("categoryIds", [])
    if isinstance(raw_list, (list, tuple, set)):
        for item in raw_list:
            val = str(item).strip()
            if val:
                ids.add(val)

    single_id = tickets_cfg.get("categoryId")
    if single_id is not None and str(single_id).strip():
        ids.add(str(single_id).strip())

    env_cat = os.environ.get("TICKET_CATEGORY_ID", "").strip()
    if env_cat:
        ids.add(env_cat)

    return ids


def extract_ticket_number(
    channel_name: str | None,
    channel_prefix: str = "ticket-",
) -> str | None:
    """Return the numeric ticket ID if channel_name matches `<prefix><digits>`."""
    if not isinstance(channel_name, str) or not channel_name:
        return None
    pattern = rf"^{re.escape(channel_prefix)}(\d+)$"
    match = re.match(pattern, channel_name.strip(), re.IGNORECASE)
    return match.group(1) if match else None


def is_ticket_channel(channel: Any, tickets_cfg: dict[str, Any]) -> bool:
    """Return True if the channel is in a watched ticket category or matches `ticket-####`."""
    cat_id = getattr(channel, "category_id", None)
    if cat_id is None:
        cat_obj = getattr(channel, "category", None)
        cat_id = getattr(cat_obj, "id", None)

    watched_categories = get_configured_ticket_category_ids(tickets_cfg)
    if cat_id is not None and str(cat_id) in watched_categories:
        return True

    channel_prefix = str(tickets_cfg.get("channelPrefix", "ticket-"))
    return extract_ticket_number(getattr(channel, "name", None), channel_prefix) is not None


def build_renamed_ticket_name(
    channel_name: str | None,
    target_prefix: str,
    channel_prefix: str = "ticket-",
    *,
    allow_fallback: bool = False,
) -> str | None:
    """Build `<target_prefix><suffix>` from a ticket channel name."""
    if not isinstance(channel_name, str) or not channel_name.strip():
        return None

    clean = channel_name.strip()
    if clean.lower().startswith(target_prefix.lower()):
        return None

    ticket_number = extract_ticket_number(clean, channel_prefix)
    if ticket_number is not None:
        return f"{target_prefix}{ticket_number}"[:100]

    prefix_match = re.search(rf"{re.escape(channel_prefix)}(.+)$", clean, re.IGNORECASE)
    if prefix_match:
        suffix = prefix_match.group(1).lstrip("-_")
        if suffix:
            return f"{target_prefix}{suffix}"[:100]

    trailing_digits = re.search(r"[-_](\d+)$", clean)
    if trailing_digits:
        return f"{target_prefix}{trailing_digits.group(1)}"[:100]

    if allow_fallback:
        return f"{target_prefix}{clean}"[:100]

    return None


def _match_member_by_username(members: Any, clean_name: str) -> Any | None:
    target = clean_name.lower()
    for member in members or ():
        candidates = (
            getattr(member, "name", None),
            getattr(member, "global_name", None),
            getattr(member, "display_name", None),
        )
        if any(isinstance(c, str) and c.lower() == target for c in candidates):
            return member
    return None


async def resolve_ticket_mentions(
    guild: Any,
    user_targets: list[str] | None,
    role_targets: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Resolve usernames/IDs and role names/IDs into Discord mention strings.

    Returns (mentions, unresolved_usernames).
    """
    mentions: list[str] = []
    unresolved: list[str] = []

    for raw_target in user_targets or []:
        if not isinstance(raw_target, str):
            continue
        cleaned = raw_target.strip()
        if not cleaned:
            continue

        id_match = re.fullmatch(r"<@!?(\d+)>|(\d+)", cleaned)
        if id_match:
            user_id = id_match.group(1) or id_match.group(2)
            mention = f"<@{user_id}>"
            if mention not in mentions:
                mentions.append(mention)
            continue

        clean_name = cleaned.lstrip("@")
        member = _match_member_by_username(getattr(guild, "members", ()), clean_name)

        if member is None and hasattr(guild, "query_members"):
            try:
                queried = await guild.query_members(query=clean_name, limit=10)
                member = _match_member_by_username(queried, clean_name)
            except Exception:
                member = None

        if member is not None:
            mention = f"<@{member.id}>"
            if mention not in mentions:
                mentions.append(mention)
            continue

        # Fallback: check if a role matches the name
        role_match = None
        for role in getattr(guild, "roles", ()) or ():
            if isinstance(getattr(role, "name", None), str) and role.name.lower() == clean_name.lower():
                role_match = role
                break

        if role_match is not None:
            mention = f"<@&{role_match.id}>"
            if mention not in mentions:
                mentions.append(mention)
        else:
            unresolved.append(clean_name)
            mentions.append(f"@{clean_name}")

    for raw_role in role_targets or []:
        if not isinstance(raw_role, str):
            continue
        cleaned = raw_role.strip()
        if not cleaned:
            continue

        role_id_match = re.fullmatch(r"<@&(\d+)>|(\d+)", cleaned)
        if role_id_match:
            role_id = role_id_match.group(1) or role_id_match.group(2)
            mention = f"<@&{role_id}>"
            if mention not in mentions:
                mentions.append(mention)
            continue

        clean_role = cleaned.lstrip("@")
        role_obj = None
        for role in getattr(guild, "roles", ()) or ():
            if isinstance(getattr(role, "name", None), str) and role.name.lower() == clean_role.lower():
                role_obj = role
                break

        if role_obj is not None:
            mention = f"<@&{role_obj.id}>"
            if mention not in mentions:
                mentions.append(mention)
        else:
            mentions.append(f"@{clean_role}")

    return mentions, unresolved


class TicketCategoryView(discord.ui.View):
    """Persistent Buy / Support category selector posted in ticket-#### channels."""

    def __init__(self, bot: ModerationBot, *, disabled: bool = False) -> None:
        super().__init__(timeout=None)
        self.bot = bot
        if disabled:
            self.disable_all()

    def disable_all(self) -> None:
        for child in self.children:
            if isinstance(child, discord.ui.Button):
                child.disabled = True

    @discord.ui.button(
        label="Buy",
        style=discord.ButtonStyle.success,
        emoji="🛒",
        custom_id="ticket_system:buy",
    )
    async def buy_button(
        self,
        interaction: discord.Interaction,
        button: discord.ui.Button[TicketCategoryView],
    ) -> None:
        await self.handle_buy(interaction)

    @discord.ui.button(
        label="Support",
        style=discord.ButtonStyle.primary,
        emoji="🛠️",
        custom_id="ticket_system:support",
    )
    async def support_button(
        self,
        interaction: discord.Interaction,
        button: discord.ui.Button[TicketCategoryView],
    ) -> None:
        await self.handle_support(interaction)

    async def _disable_prompt_buttons(self, interaction: discord.Interaction) -> None:
        if interaction.message is None:
            return
        try:
            await interaction.message.edit(view=TicketCategoryView(self.bot, disabled=True))
        except discord.DiscordException:
            pass

    async def handle_buy(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer()
        await self._disable_prompt_buttons(interaction)

        channel = interaction.channel
        guild = interaction.guild
        tickets_cfg = self.bot.config.get("tickets", {})
        channel_prefix = str(tickets_cfg.get("channelPrefix", "ticket-"))
        purchase_prefix = str(tickets_cfg.get("purchasePrefix", "purchase-"))

        renamed_to: str | None = None
        if channel is not None and hasattr(channel, "edit") and hasattr(channel, "name"):
            new_name = build_renamed_ticket_name(
                channel.name,
                purchase_prefix,
                channel_prefix,
                allow_fallback=True,
            )
            if new_name and new_name != channel.name:
                try:
                    await channel.edit(
                        name=new_name,
                        reason=f"Ticket marked as Buy by {interaction.user}",
                    )
                    renamed_to = new_name
                except discord.DiscordException as exc:
                    LOGGER.warning(
                        "Failed to rename ticket channel %s to %s: %s",
                        channel.name,
                        new_name,
                        exc,
                    )

        buy_targets = list(tickets_cfg.get("buyPingUsers", ["furnaced_to_death", "zks8"]))
        mentions, unresolved = await resolve_ticket_mentions(guild, buy_targets)
        if unresolved:
            LOGGER.warning(
                "Could not resolve Buy ping username(s) %s to user IDs; "
                "use `/tickets setbuypings` or enable ENABLE_MEMBERS_INTENT=true.",
                unresolved,
            )

        ping_line = " ".join(mentions)
        embed = discord.Embed(
            title="🛒 Purchase Ticket",
            description=(
                f"{interaction.user.mention} selected **Buy**.\n"
                "Please share what you would like to purchase and a seller will be with you shortly."
            ),
            color=discord.Color.green(),
        )
        if renamed_to:
            embed.set_footer(text=f"Channel renamed to #{renamed_to}")

        content = f"{ping_line} — New **Buy** ticket opened by {interaction.user.mention}!"
        await interaction.followup.send(
            content=content,
            embed=embed,
            allowed_mentions=discord.AllowedMentions(
                users=True,
                roles=True,
                everyone=False,
            ),
        )

    async def handle_support(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer()
        await self._disable_prompt_buttons(interaction)

        channel = interaction.channel
        guild = interaction.guild
        tickets_cfg = self.bot.config.get("tickets", {})
        channel_prefix = str(tickets_cfg.get("channelPrefix", "ticket-"))
        support_prefix = str(tickets_cfg.get("supportPrefix", "support-"))

        renamed_to: str | None = None
        if (
            tickets_cfg.get("renameSupportChannel", False)
            and channel is not None
            and hasattr(channel, "edit")
            and hasattr(channel, "name")
        ):
            new_name = build_renamed_ticket_name(
                channel.name,
                support_prefix,
                channel_prefix,
                allow_fallback=True,
            )
            if new_name and new_name != channel.name:
                try:
                    await channel.edit(
                        name=new_name,
                        reason=f"Ticket marked as Support by {interaction.user}",
                    )
                    renamed_to = new_name
                except discord.DiscordException as exc:
                    LOGGER.warning(
                        "Failed to rename support ticket channel %s to %s: %s",
                        channel.name,
                        new_name,
                        exc,
                    )

        support_users = list(tickets_cfg.get("supportPingUsers", []))
        support_roles = list(tickets_cfg.get("supportPingRoles", []))
        mentions, _ = await resolve_ticket_mentions(guild, support_users, support_roles)

        embed = discord.Embed(
            title="🛠️ Support Ticket",
            description=(
                f"{interaction.user.mention} selected **Support**.\n"
                "Please describe your issue in detail so our support team can assist you."
            ),
            color=discord.Color.blurple(),
        )
        if renamed_to:
            embed.set_footer(text=f"Channel renamed to #{renamed_to}")

        content = (
            f"{' '.join(mentions)} — Support ticket opened by {interaction.user.mention}."
            if mentions
            else f"Support ticket opened by {interaction.user.mention}."
        )
        await interaction.followup.send(
            content=content,
            embed=embed,
            allowed_mentions=discord.AllowedMentions(
                users=True,
                roles=True,
                everyone=False,
            ),
        )


# ---------------------------------------------------------------------------
# Discord Bot Client & Slash Commands
# ---------------------------------------------------------------------------


def _configure_logging() -> logging.Logger:
    logging.basicConfig(
        level=logging.INFO,
        format="[%(asctime)s] [%(levelname)s] %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )
    return logging.getLogger("modbot")


LOGGER = _configure_logging()


class ModerationBot(commands.Bot):
    """Discord bot with automated emoji-safe chat moderation, public warnings, and tickets."""

    def __init__(self, config: dict[str, Any]) -> None:
        intents = discord.Intents.default()
        intents.message_content = True
        if _parse_bool_env(os.environ.get("ENABLE_MEMBERS_INTENT")) is True:
            intents.members = True

        super().__init__(command_prefix="!", intents=intents, help_command=None)
        self.config = config
        self.warning_store = WarningStore(config["warningsFilePath"])
        self.warning_service = WarningService(self.warning_store, config)
        self.moderation_filter = ModerationFilter(config)
        self._prompted_ticket_channels: set[int] = set()

    async def setup_hook(self) -> None:
        self.add_view(TicketCategoryView(self))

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
        for cat_id_str in sorted(
            get_configured_ticket_category_ids(self.config.get("tickets", {}))
        ):
            if not cat_id_str.isdigit():
                continue
            cat = self.get_channel(int(cat_id_str))
            if cat is None:
                LOGGER.warning(
                    "Watched ticket category %s is not visible in cache. "
                    "If it is private, grant the bot role 'View Channel', 'Send Messages', "
                    "'Embed Links', and 'Manage Channels' permissions on that category.",
                    cat_id_str,
                )
            else:
                LOGGER.info(
                    "Watching ticket category #%s (ID: %s).",
                    getattr(cat, "name", cat_id_str),
                    cat_id_str,
                )
                me = getattr(cat.guild, "me", None)
                if me is not None and hasattr(cat, "permissions_for"):
                    perms = cat.permissions_for(me)
                    missing = [
                        label
                        for ok, label in (
                            (perms.view_channel, "View Channel"),
                            (perms.send_messages, "Send Messages"),
                            (perms.embed_links, "Embed Links"),
                            (perms.manage_channels, "Manage Channels"),
                        )
                        if not ok
                    ]
                    if missing:
                        LOGGER.warning(
                            "Missing permission(s) %s on ticket category #%s (%s).",
                            ", ".join(missing),
                            getattr(cat, "name", cat_id_str),
                            cat_id_str,
                        )

    async def on_guild_channel_create(self, channel: discord.abc.GuildChannel) -> None:
        if not isinstance(channel, discord.TextChannel):
            return
        await self.handle_ticket_channel_created(channel)

    async def on_guild_channel_update(
        self,
        before: discord.abc.GuildChannel,
        after: discord.abc.GuildChannel,
    ) -> None:
        if not isinstance(after, discord.TextChannel):
            return
        if getattr(before, "category_id", None) == getattr(after, "category_id", None):
            return
        tickets_cfg = self.config.get("tickets", {})
        watched_categories = get_configured_ticket_category_ids(tickets_cfg)
        after_cat = getattr(after, "category_id", None)
        if after_cat is None or str(after_cat) not in watched_categories:
            return
        created_at = getattr(after, "created_at", None)
        if created_at is not None:
            age_seconds = (datetime.now(timezone.utc) - created_at).total_seconds()
            if age_seconds > 60:
                return
        await self.handle_ticket_channel_created(after)

    async def handle_ticket_channel_created(self, channel: Any) -> bool:
        tickets_cfg = self.config.get("tickets", {})
        if not tickets_cfg.get("enabled", True):
            return False

        channel_id = getattr(channel, "id", None)
        if channel_id is not None and channel_id in self._prompted_ticket_channels:
            return False

        if not is_ticket_channel(channel, tickets_cfg):
            return False

        if channel_id is not None:
            self._prompted_ticket_channels.add(channel_id)

        delay = float(tickets_cfg.get("initialDelaySeconds", 1.0))
        if delay > 0:
            await asyncio.sleep(delay)

        if not is_ticket_channel(channel, tickets_cfg):
            if channel_id is not None:
                self._prompted_ticket_channels.discard(channel_id)
            return False

        prompt_embed = discord.Embed(
            title="Ticket Category",
            description=(
                "Please choose an option below:\n"
                "• **Buy** — Purchase inquiry (pings staff & renames ticket)\n"
                "• **Support** — General help & support"
            ),
            color=discord.Color.blurple(),
        )
        try:
            await channel.send(
                content="What is the ticket for?",
                embed=prompt_embed,
                view=TicketCategoryView(self),
            )
            return True
        except discord.DiscordException as exc:
            if channel_id is not None:
                self._prompted_ticket_channels.discard(channel_id)
            LOGGER.warning(
                "Could not send ticket prompt in #%s: %s",
                getattr(channel, "name", channel),
                exc,
            )
            return False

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
        links_cfg = cfg.get("links", {})
        allowlist_label = (
            f"Allowlist Only ({len(bot.moderation_filter.get_allowed_domains())} trusted domains)"
            if links_cfg.get("allowlistOnly", True)
            else "Blocklist Only"
        )
        embed.add_field(
            name="Link Filter",
            value=f"{allowlist_label} | Invites Blocked: {bool(links_cfg.get('blockDiscordInvites', True))}",
            inline=False,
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
        name="domains",
        description="List all trusted website domains allowed by the link filter.",
    )
    async def modfilter_domains(interaction: discord.Interaction) -> None:
        domains = bot.moderation_filter.get_allowed_domains()
        if not domains:
            await interaction.response.send_message(
                "No trusted domains are currently configured.",
                ephemeral=True,
            )
            return

        embed = discord.Embed(
            title="Trusted Allowed Domains (YouTube, TikTok & Trusted Sites)",
            description="\n".join(f"• `{d}`" for d in domains),
            color=discord.Color.blurple(),
        )
        embed.set_footer(text=f"Total trusted domains: {len(domains)}")
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @modfilter_group.command(
        name="adddomain",
        description="Add a trusted website domain to the link allowlist.",
    )
    @app_commands.describe(domain="Domain or URL to trust (e.g. twitch.tv)")
    async def modfilter_adddomain(
        interaction: discord.Interaction,
        domain: app_commands.Range[str, 3, 120],
    ) -> None:
        added = bot.moderation_filter.add_allowed_domain(domain)
        if not added:
            await interaction.response.send_message(
                f"`{domain.strip().lower()}` is invalid or already in the trusted domains list.",
                ephemeral=True,
            )
            return

        save_moderation_overrides(
            allowed_domains=bot.moderation_filter.get_allowed_domains(),
            overrides_path=bot.config.get("overridesPath"),
        )
        await interaction.response.send_message(
            f"Added `{added}` to the trusted website allowlist.",
            ephemeral=True,
        )

    @modfilter_group.command(
        name="removedomain",
        description="Remove a website domain from the trusted allowlist.",
    )
    @app_commands.describe(domain="Domain to remove from the allowlist")
    async def modfilter_removedomain(
        interaction: discord.Interaction,
        domain: app_commands.Range[str, 3, 120],
    ) -> None:
        removed = bot.moderation_filter.remove_allowed_domain(domain)
        if not removed:
            await interaction.response.send_message(
                f"`{domain.strip().lower()}` was not found in the trusted domains list.",
                ephemeral=True,
            )
            return

        save_moderation_overrides(
            allowed_domains=bot.moderation_filter.get_allowed_domains(),
            overrides_path=bot.config.get("overridesPath"),
        )
        await interaction.response.send_message(
            f"Removed `{removed}` from the trusted website allowlist.",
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

    tickets_group = app_commands.Group(
        name="tickets",
        description="Inspect and configure automated ticket-#### triage & staff pings.",
        guild_only=True,
        default_permissions=discord.Permissions(manage_guild=True),
    )

    @tickets_group.command(
        name="status",
        description="Show current ticket system configuration and ping targets.",
    )
    async def tickets_status(interaction: discord.Interaction) -> None:
        tcfg = bot.config.get("tickets", {})
        buy_pings = tcfg.get("buyPingUsers", [])
        support_users = tcfg.get("supportPingUsers", [])
        support_roles = tcfg.get("supportPingRoles", [])
        category_ids = sorted(get_configured_ticket_category_ids(tcfg))

        embed = discord.Embed(
            title="Ticket System Status",
            color=discord.Color.blurple(),
        )
        embed.add_field(
            name="Enabled",
            value=str(bool(tcfg.get("enabled", True))),
            inline=True,
        )
        embed.add_field(
            name="Trigger Pattern",
            value=f"`{tcfg.get('channelPrefix', 'ticket-')}####`",
            inline=True,
        )
        embed.add_field(
            name="Buy Rename Prefix",
            value=f"`{tcfg.get('purchasePrefix', 'purchase-')}####`",
            inline=True,
        )
        embed.add_field(
            name="Watched Category IDs",
            value=", ".join(f"`{cid}`" for cid in category_ids) if category_ids else "None",
            inline=False,
        )
        embed.add_field(
            name="Buy Ping Targets",
            value=", ".join(f"`{u}`" for u in buy_pings) if buy_pings else "None",
            inline=False,
        )
        embed.add_field(
            name="Support Ping Targets",
            value=(
                ", ".join([*(f"`{u}`" for u in support_users), *(f"`role:{r}`" for r in support_roles)])
                or "None"
            ),
            inline=False,
        )
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @tickets_group.command(
        name="setcategory",
        description="Set the Discord category where any newly created channel starts a ticket.",
    )
    @app_commands.describe(category="Category channel to watch for new ticket channels")
    async def tickets_setcategory(
        interaction: discord.Interaction,
        category: discord.CategoryChannel,
    ) -> None:
        cat_ids = [str(category.id)]
        bot.config.setdefault("tickets", {})["categoryIds"] = cat_ids
        save_moderation_overrides(
            tickets_updates={"categoryIds": cat_ids},
            overrides_path=bot.config.get("overridesPath"),
        )
        await interaction.response.send_message(
            f"Updated watched ticket category to **{category.name}** (`{category.id}`).",
            ephemeral=True,
        )

    @tickets_group.command(
        name="setbuypings",
        description="Set the exact members to ping when a buyer clicks Buy.",
    )
    @app_commands.describe(
        user1="First staff member to ping on Buy",
        user2="Second staff member to ping on Buy (optional)",
        user3="Third staff member to ping on Buy (optional)",
    )
    async def tickets_setbuypings(
        interaction: discord.Interaction,
        user1: discord.Member,
        user2: discord.Member | None = None,
        user3: discord.Member | None = None,
    ) -> None:
        selected = [u for u in (user1, user2, user3) if u is not None]
        user_ids = list(dict.fromkeys(str(u.id) for u in selected))
        bot.config.setdefault("tickets", {})["buyPingUsers"] = user_ids
        save_moderation_overrides(
            tickets_updates={"buyPingUsers": user_ids},
            overrides_path=bot.config.get("overridesPath"),
        )
        mentions = " ".join(u.mention for u in selected)
        await interaction.response.send_message(
            f"Updated **Buy** ticket pings to: {mentions}",
            ephemeral=True,
        )

    @tickets_group.command(
        name="setsupportpings",
        description="Configure optional role or member to ping when Support is clicked.",
    )
    @app_commands.describe(
        role="Support role to ping (omit both options to clear support pings)",
        user="Support member to ping (optional)",
    )
    async def tickets_setsupportpings(
        interaction: discord.Interaction,
        role: discord.Role | None = None,
        user: discord.Member | None = None,
    ) -> None:
        role_ids = [str(role.id)] if role is not None else []
        user_ids = [str(user.id)] if user is not None else []
        tickets_cfg = bot.config.setdefault("tickets", {})
        tickets_cfg["supportPingRoles"] = role_ids
        tickets_cfg["supportPingUsers"] = user_ids
        save_moderation_overrides(
            tickets_updates={
                "supportPingRoles": role_ids,
                "supportPingUsers": user_ids,
            },
            overrides_path=bot.config.get("overridesPath"),
        )

        if not role_ids and not user_ids:
            await interaction.response.send_message(
                "Cleared **Support** ticket pings.",
                ephemeral=True,
            )
            return

        targets = [*( [role.mention] if role else [] ), *( [user.mention] if user else [] )]
        await interaction.response.send_message(
            f"Updated **Support** ticket pings to: {' '.join(targets)}",
            ephemeral=True,
        )

    bot.tree.add_command(tickets_group)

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
