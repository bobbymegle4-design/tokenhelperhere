"""
Voice Joiner — Standalone voice channel joiner.
Reads tokens from tokens.txt (one per line), connects them all to voice.
Usage: python voice_joiner.py
"""
import json, time, threading, base64, sys, os
from concurrent.futures import ThreadPoolExecutor
from curl_cffi import requests as cffi_requests
import websocket as ws_lib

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

# Session pool
_session_pool = []
_session_pool_lock = threading.Lock()
_session_pool_idx = 0

def _init_sessions(n=6):
    global _session_pool
    for _ in range(n):
        _session_pool.append(cffi_requests.Session(impersonate='chrome'))

def _get_session():
    global _session_pool_idx
    with _session_pool_lock:
        s = _session_pool[_session_pool_idx % len(_session_pool)]
        _session_pool_idx += 1
        return s

def _discord_get(token, path):
    return _get_session().get(f'{DISCORD_API}{path}', headers=_headers_no_ct(token), timeout=15)

# ── Global stop event ──
stop = threading.Event()

def _recv_json(ws, deadline=None):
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
                continue
            raise
        if not raw:
            continue
        try:
            return json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            continue

def _connect_one(token, idx, total, guild_id, vc_id):
    label = f'[{idx}/{total}] {token[:20]}...'
    backoff = 5
    max_backoff = 120
    was_connected = False
    fail_count = 0
    max_initial_failures = 3

    while not stop.is_set():
        ws = None
        try:
            ws = ws_lib.create_connection(
                'wss://gateway.discord.gg/?v=9&encoding=json',
                header=[f'User-Agent: {_UA}', 'Origin: https://discord.com'],
                timeout=30
            )
            hello = _recv_json(ws, deadline=time.time() + 15)
            hb = hello.get('d', {}).get('heartbeat_interval', 41250) / 1000

            ws.send(json.dumps({'op': 2, 'd': {
                'token': token, 'capabilities': 30717,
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
                if d.get('s') is not None:
                    seq = d['s']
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
                    fail_count += 1
                    if fail_count >= max_initial_failures:
                        print(f'  {label} ✗ not in guild / no access — skipping')
                        return
                    print(f'  {label} ✗ READY timeout, retrying in {backoff}s...')
                stop.wait(backoff)
                backoff = min(backoff * 2, max_backoff)
                continue

            # Voice state update (op 4)
            ws.send(json.dumps({'op': 4, 'd': {
                'guild_id': guild_id, 'channel_id': vc_id,
                'self_mute': False, 'self_deaf': False, 'self_video': False
            }}))

            # Wait for VOICE_STATE_UPDATE
            deadline_v = time.time() + 15
            joined = False
            while time.time() < deadline_v and not stop.is_set():
                d = _recv_json(ws, deadline=deadline_v)
                if d.get('s') is not None:
                    seq = d['s']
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
                    fail_count += 1
                    if fail_count >= max_initial_failures:
                        print(f'  {label} ✗ not in guild / no access — skipping')
                        return
                    print(f'  {label} ✗ VC join not confirmed, retrying in {backoff}s...')
                stop.wait(backoff)
                backoff = min(backoff * 2, max_backoff)
                continue

            if not was_connected:
                print(f'  {label} ✓ Connected to VC {vc_id}')
            else:
                print(f'  {label} ↻ Reconnected to VC {vc_id}')
            was_connected = True
            backoff = 5

            # Heartbeat loop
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
                    if d.get('s') is not None:
                        seq = d['s']
                    if d.get('op') == 1:
                        ws.send(json.dumps({'op': 1, 'd': seq}))
                        next_hb = time.time() + hb
                    elif d.get('op') in (7, 9):
                        break
                except:
                    break

            try: ws.close()
            except: pass

            if not stop.is_set():
                print(f'  {label} ↻ Disconnected, reconnecting in {backoff}s...')
                stop.wait(backoff)

        except Exception as e:
            if stop.is_set():
                try:
                    if ws: ws.close()
                except: pass
                return
            if not was_connected:
                fail_count += 1
                if fail_count >= max_initial_failures:
                    print(f'  {label} ✗ not in guild / no access — skipping')
                    try:
                        if ws: ws.close()
                    except: pass
                    return
            print(f'  {label} ✗ {e}, reconnecting in {backoff}s...')
            try:
                if ws: ws.close()
            except: pass
            stop.wait(backoff)
            backoff = min(backoff * 2, max_backoff)

    print(f'  {label} · Stopped')


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    tokens_file = os.path.join(script_dir, 'tokens.txt')

    if not os.path.exists(tokens_file):
        print(f'tokens.txt not found in {script_dir}')
        sys.exit(1)

    with open(tokens_file, 'r', encoding='utf-8') as f:
        tokens = [line.strip() for line in f if line.strip()]

    if not tokens:
        print('No tokens in tokens.txt')
        sys.exit(1)

    print(f'Loaded {len(tokens)} tokens')
    _init_sessions()

    guild_id = input('Guild ID: ').strip()
    if not guild_id:
        print('Guild ID required')
        sys.exit(1)

    channel_id = input('Channel ID (empty = auto-detect all VCs): ').strip()

    # Auto-detect voice channels if no channel specified
    target_channels = []
    if channel_id:
        target_channels = [channel_id]
    else:
        print(f'Auto-detecting voice channels in guild {guild_id}...')
        for tok in tokens:
            try:
                for _retry in range(3):
                    r = _discord_get(tok, f'/guilds/{guild_id}/channels')
                    if r.status_code == 429:
                        try:
                            wait = r.json().get('retry_after', 3)
                        except Exception:
                            wait = 3
                        print(f'  429, waiting {wait:.1f}s...')
                        time.sleep(wait + 0.5)
                        continue
                    break
                if r.status_code == 200:
                    chs = r.json()
                    vcs = [c for c in chs if c.get('type') in (2, 13)]
                    if vcs:
                        target_channels = [c['id'] for c in vcs]
                        names = [f'#{c.get("name", c["id"])}' for c in vcs]
                        print(f'Found {len(vcs)} voice channels: {", ".join(names)}')
                        break
                    else:
                        print(f'  200 but no voice channels, trying next token...')
                        time.sleep(0.5)
                elif r.status_code in (401, 403):
                    print(f'  {r.status_code}, trying next token...')
                    time.sleep(0.5)
                else:
                    print(f'  {r.status_code}, trying next token...')
                    time.sleep(0.5)
            except Exception:
                continue

        if not target_channels:
            print('No accessible voice channels found')
            sys.exit(1)

    # Assign tokens round-robin to channels
    assignments = []
    for i, tok in enumerate(tokens):
        ch = target_channels[i % len(target_channels)]
        assignments.append((tok, ch))

    if len(target_channels) > 1:
        for ch_id in target_channels:
            count = sum(1 for _, c in assignments if c == ch_id)
            print(f'  {ch_id}: {count} tokens')

    print(f'═══ Connecting {len(tokens)} tokens ═══')

    threads = []
    for idx, (tok, vc_id) in enumerate(assignments):
        if stop.is_set():
            break
        th = threading.Thread(target=_connect_one, args=(tok, idx + 1, len(tokens), guild_id, vc_id), daemon=True)
        th.start()
        threads.append(th)
        time.sleep(0.4)

    print('All tokens connecting. Press Ctrl+C to stop.')
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print('\nStopping all connections...')
        stop.set()

    for th in threads:
        th.join(timeout=10)

    print('═══ All disconnected ═══')


if __name__ == '__main__':
    main()
