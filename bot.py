#!/usr/bin/env python3
"""
Telegram bot: monitors Gmail for emails from a specific sender,
follows the link inside the email, extracts a code from the page,
and sends it to the configured Telegram group chat.
"""

import os
import json
import imaplib
import email
import email.header
import re
import logging
from pathlib import Path

import requests
from bs4 import BeautifulSoup
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes
from dotenv import load_dotenv

load_dotenv()

# ─── Configuration ────────────────────────────────────────────────────────────
TELEGRAM_TOKEN  = os.getenv("TELEGRAM_TOKEN", "")
EMAIL_ADDRESS   = os.getenv("EMAIL_ADDRESS", "temporary.zalukaevegor@gmail.com")
EMAIL_PASSWORD  = os.getenv("EMAIL_PASSWORD", "")   # Gmail App Password
CHECK_INTERVAL  = int(os.getenv("CHECK_INTERVAL", "300"))  # seconds (default 5 min)
CONFIG_FILE     = Path("config.json")

# ─── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)


# ─── Persistent config ────────────────────────────────────────────────────────
def load_config() -> dict:
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE, encoding="utf-8") as f:
            return json.load(f)
    return {
        "allowed_chat_id": None,
        "tracked_sender": None,
        "last_email_uid": None,
        "auto_check": False,
    }


def save_config(cfg: dict) -> None:
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)


config = load_config()


# ─── Email helpers ────────────────────────────────────────────────────────────
def _decode_header(value: str) -> str:
    """Decode a possibly encoded email header field."""
    parts = []
    for raw, enc in email.header.decode_header(value):
        if isinstance(raw, bytes):
            parts.append(raw.decode(enc or "utf-8", errors="replace"))
        else:
            parts.append(raw)
    return "".join(parts)


def fetch_latest_email(sender_email: str) -> tuple[email.message.Message | None, str]:
    """
    Connect to Gmail via IMAP, find the latest email from *sender_email*.
    Returns (message_object, uid_string) or (None, error_text).
    """
    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com", 993)
        mail.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
        mail.select("INBOX")

        status, data = mail.search(None, f'FROM "{sender_email}"')
        if status != "OK" or not data[0]:
            mail.logout()
            return None, "Писем от этого отправителя не найдено."

        uid = data[0].split()[-1]          # latest
        status, msg_data = mail.fetch(uid, "(RFC822)")
        mail.logout()

        if status != "OK":
            return None, "Ошибка при получении письма с сервера."

        msg = email.message_from_bytes(msg_data[0][1])
        return msg, uid.decode()

    except imaplib.IMAP4.error as exc:
        logger.error("IMAP error: %s", exc)
        return None, f"Ошибка IMAP: {exc}"
    except Exception as exc:
        logger.error("Email fetch error: %s", exc)
        return None, f"Ошибка: {exc}"


def extract_links(msg: email.message.Message) -> list[tuple[str, str]]:
    """Return list of (link_text, href) found in the HTML body of *msg*."""
    links: list[tuple[str, str]] = []

    def _parse_html(html: str) -> None:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all("a", href=True):
            href: str = tag["href"]
            if href.startswith("http"):
                text = tag.get_text(strip=True) or href
                links.append((text, href))

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/html":
                charset = part.get_content_charset() or "utf-8"
                _parse_html(part.get_payload(decode=True).decode(charset, errors="ignore"))
                break
    elif msg.get_content_type() == "text/html":
        charset = msg.get_content_charset() or "utf-8"
        _parse_html(msg.get_payload(decode=True).decode(charset, errors="ignore"))

    return links


def extract_code_from_url(url: str) -> tuple[str | None, str]:
    """
    Fetch *url* and try to extract a verification / OTP code.
    Returns (code_or_None, fallback_page_text).
    """
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8",
    }
    try:
        resp = requests.get(url, headers=headers, timeout=15, allow_redirects=True)
        resp.raise_for_status()
    except requests.RequestException as exc:
        logger.error("HTTP error for %s: %s", url, exc)
        return None, f"Не удалось открыть ссылку: {exc}"

    soup = BeautifulSoup(resp.text, "html.parser")
    for tag in soup(["script", "style", "meta", "link", "noscript"]):
        tag.decompose()

    # 1) Dedicated code/otp/token elements
    for elem in soup.find_all(
        ["code", "pre", "span", "div", "p", "b", "strong"],
        class_=re.compile(r"code|otp|token|key|pin|verif", re.I),
    ):
        val = elem.get_text(strip=True)
        if val and len(val) <= 64:
            return val, resp.url

    page_text = soup.get_text(separator="\n", strip=True)

    # 2) Keyword-prefixed code
    kw_match = re.search(
        r"(?:code|код|token|токен|pin|key|ключ)[:\s]+([A-Za-z0-9\-_]{4,32})",
        page_text, re.IGNORECASE,
    )
    if kw_match:
        return kw_match.group(1), resp.url

    # 3) 6-8 digit OTP
    digit_match = re.search(r"\b(\d{6,8})\b", page_text)
    if digit_match:
        return digit_match.group(1), resp.url

    # 4) Uppercase alphanumeric block (typical verification codes)
    alnum_match = re.search(r"\b([A-Z0-9]{8,24})\b", page_text)
    if alnum_match:
        return alnum_match.group(1), resp.url

    # Fallback: first 800 chars of clean page text
    clean = "\n".join(l for l in page_text.splitlines() if l.strip())
    return None, clean[:800] or "Страница пуста."


# ─── Authorization ────────────────────────────────────────────────────────────
def authorized(update: Update) -> bool:
    cid = update.effective_chat.id
    # Before the bot is locked to a chat, accept any message
    if config["allowed_chat_id"] is None:
        return True
    return cid == config["allowed_chat_id"]


# ─── Command: /start ──────────────────────────────────────────────────────────
async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    cid = update.effective_chat.id

    if config["allowed_chat_id"] is None:
        config["allowed_chat_id"] = cid
        save_config(config)
        await update.message.reply_text(
            f"Бот активирован в этой беседе (ID: {cid}).\n\n"
            "Команды:\n"
            "/setsender <email> — установить отслеживаемого отправителя\n"
            "/check — проверить почту и получить код\n"
            f"/autocheck on|off — автопроверка каждые {CHECK_INTERVAL // 60} мин\n"
            "/status — текущие настройки\n"
            "/help — справка"
        )
    elif cid == config["allowed_chat_id"]:
        await update.message.reply_text(
            "Бот уже работает в этой беседе.\n\n"
            "/setsender /check /autocheck /status /help"
        )
    else:
        await update.message.reply_text("Этот бот привязан к другой беседе.")


# ─── Command: /setsender ──────────────────────────────────────────────────────
async def cmd_setsender(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not authorized(update):
        return

    if not context.args:
        current = config.get("tracked_sender") or "не установлен"
        await update.message.reply_text(
            f"Текущий отправитель: {current}\n\nИспользование: /setsender email@domain.com"
        )
        return

    sender = context.args[0].strip().lower()
    if "@" not in sender:
        await update.message.reply_text("Укажите корректный email-адрес.")
        return

    config["tracked_sender"] = sender
    config["last_email_uid"] = None  # сбросить, чтобы обнаружить последнее письмо
    save_config(config)
    await update.message.reply_text(
        f"Отслеживаемый отправитель: {sender}\nИспользуйте /check для проверки."
    )


# ─── Command: /check ─────────────────────────────────────────────────────────
async def cmd_check(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not authorized(update):
        return

    if not config.get("tracked_sender"):
        await update.message.reply_text(
            "Отправитель не задан. Используйте: /setsender email@domain.com"
        )
        return

    sender = config["tracked_sender"]
    status_msg = await update.message.reply_text(
        f"Проверяю почту... Ищу письма от: {sender}"
    )

    msg, result = fetch_latest_email(sender)
    if msg is None:
        await status_msg.edit_text(f"Письма не найдены.\n{result}")
        return

    subject  = _decode_header(msg.get("Subject", "(без темы)"))
    from_hdr = _decode_header(msg.get("From", sender))
    date_hdr = msg.get("Date", "")
    links    = extract_links(msg)

    if not links:
        await status_msg.edit_text(
            f"Последнее письмо от: {from_hdr}\n"
            f"Тема: {subject}\n"
            f"Дата: {date_hdr}\n\n"
            "Ссылок в письме не найдено."
        )
        return

    await status_msg.edit_text(
        f"Письмо от: {from_hdr}\n"
        f"Тема: {subject}\n"
        f"Дата: {date_hdr}\n\n"
        f"Найдено ссылок: {len(links)} — перехожу по первой…"
    )

    link_text, link_url = links[0]
    code, fallback = extract_code_from_url(link_url)

    chat_id = update.effective_chat.id
    if code:
        await context.bot.send_message(
            chat_id=chat_id,
            text=(
                f"Код получен!\n\n"
                f"Кнопка: {link_text}\n"
                f"URL: {link_url}\n\n"
                f"КОД: `{code}`"
            ),
            parse_mode="Markdown",
        )
    else:
        await context.bot.send_message(
            chat_id=chat_id,
            text=(
                f"Автоматически найти код не удалось.\n\n"
                f"Кнопка: {link_text}\n"
                f"URL: {link_url}\n\n"
                f"Содержимое страницы:\n```\n{fallback}\n```"
            ),
            parse_mode="Markdown",
        )


# ─── Command: /autocheck ─────────────────────────────────────────────────────
async def cmd_autocheck(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not authorized(update):
        return

    if not context.args or context.args[0] not in ("on", "off"):
        state = "включена" if config.get("auto_check") else "выключена"
        await update.message.reply_text(
            f"Автопроверка сейчас {state}.\nИспользование: /autocheck on  или  /autocheck off"
        )
        return

    enable = context.args[0] == "on"
    config["auto_check"] = enable
    save_config(config)

    if enable:
        # Remove duplicate jobs first
        for job in context.job_queue.get_jobs_by_name("auto_check"):
            job.schedule_removal()
        context.job_queue.run_repeating(
            _auto_check_job,
            interval=CHECK_INTERVAL,
            first=10,
            name="auto_check",
            chat_id=update.effective_chat.id,
        )
        await update.message.reply_text(
            f"Автопроверка включена. Интервал: каждые {CHECK_INTERVAL // 60} мин."
        )
    else:
        for job in context.job_queue.get_jobs_by_name("auto_check"):
            job.schedule_removal()
        await update.message.reply_text("Автопроверка выключена.")


# ─── Command: /status ────────────────────────────────────────────────────────
async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not authorized(update):
        return

    sender = config.get("tracked_sender") or "не установлен"
    auto   = "включена" if config.get("auto_check") else "выключена"
    locked = config.get("allowed_chat_id", "не установлен")

    await update.message.reply_text(
        f"Статус бота:\n\n"
        f"Почта: {EMAIL_ADDRESS}\n"
        f"Отслеживаемый отправитель: {sender}\n"
        f"Автопроверка: {auto} (каждые {CHECK_INTERVAL // 60} мин)\n"
        f"Привязанный chat_id: {locked}"
    )


# ─── Command: /help ───────────────────────────────────────────────────────────
async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not authorized(update):
        return

    await update.message.reply_text(
        "Команды бота:\n\n"
        "/start — активировать бота в этой беседе\n"
        "/setsender email@domain.com — задать отслеживаемый адрес отправителя\n"
        "/check — проверить почту и получить код\n"
        f"/autocheck on|off — автопроверка каждые {CHECK_INTERVAL // 60} мин\n"
        "/status — текущие настройки\n"
        "/help — эта справка\n\n"
        f"Почта для проверки: {EMAIL_ADDRESS}"
    )


# ─── Scheduled job ────────────────────────────────────────────────────────────
async def _auto_check_job(context: ContextTypes.DEFAULT_TYPE) -> None:
    """Run automatically every CHECK_INTERVAL seconds and report new codes."""
    sender  = config.get("tracked_sender")
    chat_id = config.get("allowed_chat_id")
    if not sender or not chat_id:
        return

    msg, result = fetch_latest_email(sender)
    if msg is None:
        return

    # Only act if there's a new email we haven't seen yet
    uid = result
    if uid == config.get("last_email_uid"):
        return

    config["last_email_uid"] = uid
    save_config(config)

    subject = _decode_header(msg.get("Subject", "(без темы)"))
    links   = extract_links(msg)

    if not links:
        await context.bot.send_message(
            chat_id=chat_id,
            text=f"Новое письмо от {sender}\nТема: {subject}\n(Ссылок не найдено)",
        )
        return

    link_text, link_url = links[0]
    code, fallback = extract_code_from_url(link_url)

    if code:
        await context.bot.send_message(
            chat_id=chat_id,
            text=(
                f"Новое письмо от {sender}!\n"
                f"Тема: {subject}\n\n"
                f"КОД: `{code}`"
            ),
            parse_mode="Markdown",
        )
    else:
        await context.bot.send_message(
            chat_id=chat_id,
            text=(
                f"Новое письмо от {sender}!\n"
                f"Тема: {subject}\n\n"
                f"Кнопка: {link_text}\n"
                f"Содержимое страницы:\n```\n{fallback[:600]}\n```"
            ),
            parse_mode="Markdown",
        )


# ─── Entry point ──────────────────────────────────────────────────────────────
def main() -> None:
    if not TELEGRAM_TOKEN:
        raise RuntimeError("TELEGRAM_TOKEN не задан в файле .env")
    if not EMAIL_PASSWORD:
        raise RuntimeError("EMAIL_PASSWORD не задан в файле .env")

    app = Application.builder().token(TELEGRAM_TOKEN).build()

    app.add_handler(CommandHandler("start",      cmd_start))
    app.add_handler(CommandHandler("setsender",  cmd_setsender))
    app.add_handler(CommandHandler("check",      cmd_check))
    app.add_handler(CommandHandler("autocheck",  cmd_autocheck))
    app.add_handler(CommandHandler("status",     cmd_status))
    app.add_handler(CommandHandler("help",       cmd_help))

    # Restore auto-check job after restart if it was enabled
    if config.get("auto_check") and config.get("allowed_chat_id"):
        app.job_queue.run_repeating(
            _auto_check_job,
            interval=CHECK_INTERVAL,
            first=30,
            name="auto_check",
            chat_id=config["allowed_chat_id"],
        )
        logger.info("Auto-check job restored for chat %s", config["allowed_chat_id"])

    logger.info("Bot is running. Press Ctrl+C to stop.")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
