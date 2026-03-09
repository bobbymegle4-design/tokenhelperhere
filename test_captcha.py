"""
Local test: hit the same Discord endpoints mass DM uses with 3 tokens.
Checks every response for captcha triggers (403 + captcha_key).
"""
import json, base64, time
from curl_cffi import requests as cffi_requests

DISCORD_API = 'https://discord.com/api/v9'
_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36'

_PROXY_URL = 'http://henchmanbobby_gmail_com:Fatman11@la.residential.rayobyte.com:8000'
_PROXIES = {'http': _PROXY_URL, 'https': _PROXY_URL}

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

TOKENS = [
    'REMOVED',
    'REMOVED',
    'REMOVED',
]

captcha_hits = 0
total_requests = 0

def check_captcha(r, label):
    global captcha_hits, total_requests
    total_requests += 1
    body = {}
    try:
        body = r.json()
    except Exception:
        pass

    is_captcha = False
    if r.status_code == 403 and 'captcha_key' in body:
        is_captcha = True
    elif r.status_code == 400 and 'captcha_key' in body:
        is_captcha = True
    elif isinstance(body, dict) and body.get('captcha_key'):
        is_captcha = True

    if is_captcha:
        captcha_hits += 1
        sitekey = body.get('captcha_sitekey', '?')
        service = body.get('captcha_service', '?')
        print(f'  🚨 CAPTCHA HIT on {label} | status={r.status_code} | service={service} | sitekey={sitekey}')
        print(f'     Full body: {json.dumps(body, indent=2)[:500]}')
        return True
    return False


def test_token(token):
    s = cffi_requests.Session(impersonate='chrome')
    s.proxies = _PROXIES

    short = token[:20] + '...'
    print(f'\n{"="*60}')
    print(f'TOKEN: {short}')
    print(f'{"="*60}')

    # 1) Validate token - GET /users/@me
    print('\n[1] GET /users/@me')
    try:
        r = s.get(f'{DISCORD_API}/users/@me', headers=_headers_no_ct(token), timeout=15)
        print(f'    Status: {r.status_code}')
        if check_captcha(r, '/users/@me'):
            return
        if r.status_code == 401:
            print('    ❌ Token is DEAD/INVALID')
            return
        if r.status_code == 200:
            d = r.json()
            print(f'    ✅ {d.get("username")}#{d.get("discriminator")} (ID: {d.get("id")})')
        else:
            print(f'    ⚠️ Unexpected: {r.text[:200]}')
    except Exception as e:
        print(f'    ERROR: {e}')
        return

    time.sleep(1)

    # 2) Get DM channels
    print('\n[2] GET /users/@me/channels (DM list)')
    try:
        r = s.get(f'{DISCORD_API}/users/@me/channels', headers=_headers_no_ct(token), timeout=15)
        print(f'    Status: {r.status_code}')
        if check_captcha(r, '/users/@me/channels'):
            return
        if r.status_code == 200:
            channels = r.json()
            dm_channels = [c for c in channels if c.get('type') in (1, 3)]
            print(f'    ✅ {len(dm_channels)} DM channels found')
            # Try sending to first DM channel
            if dm_channels:
                ch = dm_channels[0]
                recip = ch.get('recipients', [{}])[0].get('username', '?')
                print(f'\n[2b] POST message to DM with {recip} (channel {ch["id"]})')
                time.sleep(1)
                # Don't actually send a real message - just try with empty to see response
                # Actually let's send a test message
                pr = s.post(f'{DISCORD_API}/channels/{ch["id"]}/messages',
                           headers=_headers(token),
                           json={'content': 'test123'},
                           timeout=15)
                print(f'    Status: {pr.status_code}')
                if check_captcha(pr, f'DM send to {recip}'):
                    pass
                elif pr.status_code == 200:
                    print(f'    ✅ Message sent OK')
                    # Delete it immediately
                    try:
                        msg_id = pr.json().get('id')
                        if msg_id:
                            s.delete(f'{DISCORD_API}/channels/{ch["id"]}/messages/{msg_id}',
                                    headers=_headers(token), timeout=10)
                            print(f'    🧹 Deleted test message')
                    except:
                        pass
                elif pr.status_code == 429:
                    print(f'    ⏳ Rate limited: {pr.text[:200]}')
                else:
                    print(f'    ⚠️ Response: {pr.text[:300]}')
        else:
            print(f'    ⚠️ {r.text[:200]}')
    except Exception as e:
        print(f'    ERROR: {e}')

    time.sleep(1)

    # 3) Get guilds
    print('\n[3] GET /users/@me/guilds')
    try:
        r = s.get(f'{DISCORD_API}/users/@me/guilds', headers=_headers_no_ct(token), timeout=15)
        print(f'    Status: {r.status_code}')
        if check_captcha(r, '/users/@me/guilds'):
            return
        if r.status_code == 200:
            guilds = r.json()
            print(f'    ✅ {len(guilds)} guilds')
            # Test first guild's channels
            if guilds:
                g = guilds[0]
                gid = g['id']
                gname = g.get('name', '?')
                print(f'\n[3b] GET /guilds/{gid}/channels ({gname})')
                time.sleep(1)
                rc = s.get(f'{DISCORD_API}/guilds/{gid}/channels',
                          headers=_headers_no_ct(token), timeout=15)
                print(f'    Status: {rc.status_code}')
                if check_captcha(rc, f'guild channels {gname}'):
                    pass
                elif rc.status_code == 200:
                    text_chs = [c for c in rc.json() if c.get('type') in (0, 5)]
                    print(f'    ✅ {len(text_chs)} text channels')
                    # Try posting to first text channel
                    if text_chs:
                        ch = text_chs[0]
                        print(f'\n[3c] POST message to #{ch.get("name","?")} ({ch["id"]})')
                        time.sleep(1)
                        pr = s.post(f'{DISCORD_API}/channels/{ch["id"]}/messages',
                                   headers=_headers(token),
                                   json={'content': 'test123'},
                                   timeout=15)
                        print(f'    Status: {pr.status_code}')
                        if check_captcha(pr, f'guild msg #{ch.get("name")}'):
                            pass
                        elif pr.status_code == 200:
                            print(f'    ✅ Guild message sent OK')
                            try:
                                msg_id = pr.json().get('id')
                                if msg_id:
                                    s.delete(f'{DISCORD_API}/channels/{ch["id"]}/messages/{msg_id}',
                                            headers=_headers(token), timeout=10)
                                    print(f'    🧹 Deleted test message')
                            except:
                                pass
                        elif pr.status_code == 403:
                            print(f'    🔒 No permission (not captcha): {pr.text[:200]}')
                        elif pr.status_code == 429:
                            print(f'    ⏳ Rate limited: {pr.text[:200]}')
                        else:
                            print(f'    ⚠️ {pr.text[:300]}')
                else:
                    print(f'    ⚠️ {rc.text[:200]}')

                # 4) Try opening a DM with a guild member (the real mass DM path)
                print(f'\n[4] Try to open DM channel with a guild member')
                time.sleep(1)
                # Get member list (first page) via search
                sr = s.get(f'{DISCORD_API}/guilds/{gid}/members?limit=10',
                          headers=_headers_no_ct(token), timeout=15)
                print(f'    GET /guilds/{gid}/members?limit=10 -> Status: {sr.status_code}')
                if check_captcha(sr, 'guild members list'):
                    pass
                elif sr.status_code == 200:
                    members = sr.json()
                    # Find a member that isn't us
                    my_id = None
                    try:
                        me = s.get(f'{DISCORD_API}/users/@me', headers=_headers_no_ct(token), timeout=10)
                        if me.status_code == 200:
                            my_id = me.json().get('id')
                    except:
                        pass
                    target = None
                    for m in members:
                        u = m.get('user', {})
                        if u.get('id') != my_id and not u.get('bot', False):
                            target = u
                            break
                    if target:
                        print(f'    Found member: {target.get("username")} ({target.get("id")})')
                        time.sleep(1)
                        # Open DM channel
                        dr = s.post(f'{DISCORD_API}/users/@me/channels',
                                   headers=_headers(token),
                                   json={'recipient_id': target['id']},
                                   timeout=15)
                        print(f'    POST /users/@me/channels -> Status: {dr.status_code}')
                        if check_captcha(dr, f'open DM with {target.get("username")}'):
                            pass
                        elif dr.status_code == 200:
                            dm_ch_id = dr.json().get('id')
                            print(f'    ✅ DM channel opened: {dm_ch_id}')
                            # Try sending
                            time.sleep(1)
                            mr = s.post(f'{DISCORD_API}/channels/{dm_ch_id}/messages',
                                       headers=_headers(token),
                                       json={'content': 'test123'},
                                       timeout=15)
                            print(f'    POST message -> Status: {mr.status_code}')
                            if check_captcha(mr, f'DM msg to {target.get("username")}'):
                                pass
                            elif mr.status_code == 200:
                                print(f'    ✅ DM sent to guild member!')
                                try:
                                    msg_id = mr.json().get('id')
                                    if msg_id:
                                        s.delete(f'{DISCORD_API}/channels/{dm_ch_id}/messages/{msg_id}',
                                                headers=_headers(token), timeout=10)
                                        print(f'    🧹 Deleted')
                                except:
                                    pass
                            elif mr.status_code == 403:
                                print(f'    🔒 Cannot DM: {mr.text[:200]}')
                            else:
                                print(f'    ⚠️ {mr.text[:300]}')
                        elif dr.status_code == 403:
                            print(f'    🔒 Cannot open DM: {dr.text[:200]}')
                        else:
                            print(f'    ⚠️ {dr.text[:300]}')
                    else:
                        print('    No non-bot members found to test DM')
                elif sr.status_code == 403:
                    print(f'    🔒 No permission to list members (need GUILD_MEMBERS intent or perms)')
                    # Fallback: try relationships endpoint
                    print(f'\n[4b] Fallback: GET /users/@me/relationships')
                    fr = s.get(f'{DISCORD_API}/users/@me/relationships',
                              headers=_headers_no_ct(token), timeout=15)
                    print(f'    Status: {fr.status_code}')
                    if check_captcha(fr, 'relationships'):
                        pass
                    elif fr.status_code == 200:
                        friends = [f for f in fr.json() if f.get('type') == 1]
                        print(f'    ✅ {len(friends)} friends')
                else:
                    print(f'    ⚠️ {sr.text[:200]}')
        else:
            print(f'    ⚠️ {r.text[:200]}')
    except Exception as e:
        print(f'    ERROR: {e}')


if __name__ == '__main__':
    print('='*60)
    print('CAPTCHA DETECTION TEST')
    print(f'Testing {len(TOKENS)} tokens')
    print(f'Using proxy: {_PROXY_URL.split("@")[1]}')
    print('='*60)

    for token in TOKENS:
        test_token(token)
        time.sleep(2)

    print(f'\n\n{"="*60}')
    print(f'RESULTS:')
    print(f'  Total API requests: {total_requests}')
    print(f'  Captcha hits: {captcha_hits}')
    if captcha_hits > 0:
        print(f'  ⚠️ YES — You ARE getting hit by captchas!')
    else:
        print(f'  ✅ No captchas encountered')
    print(f'{"="*60}')
