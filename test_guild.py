"""Check if tokens are in target guild and can see channels."""
import requests
from curl_cffi import requests as cffi

GUILD = '1472050464659865742'
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36'

s = requests.Session()
s.post('https://discordmanager.lol/login', data={'username': 'admin', 'password': 'admin'}, allow_redirects=True)
r = s.get('https://discordmanager.lol/1/tokens_json')
d = r.json()
valid = d.get('valid', [])

print(f"Total valid tokens: {len(valid)}")

for t in valid[:5]:
    tok = t.get('token', '')
    uname = t.get('username', '?')
    headers = {'Authorization': tok, 'User-Agent': UA}
    
    r2 = cffi.get('https://discord.com/api/v9/users/@me/guilds', headers=headers, impersonate='chrome136')
    if r2.status_code == 200:
        guilds = r2.json()
        guild_ids = [g['id'] for g in guilds]
        in_target = GUILD in guild_ids
        print(f"{uname}: {len(guilds)} guilds, in_target={in_target}")
        
        if in_target:
            r3 = cffi.get(f'https://discord.com/api/v9/guilds/{GUILD}/channels', headers=headers, impersonate='chrome136')
            print(f"  Channels endpoint: {r3.status_code}")
            if r3.status_code == 200:
                chs = r3.json()
                vcs = [c for c in chs if c.get('type') in (2, 13)]
                print(f"  Voice channels: {len(vcs)}")
                for vc in vcs:
                    name = vc.get('name', '?')
                    cid = vc['id']
                    # Check permission_overwrites
                    overwrites = vc.get('permission_overwrites', [])
                    connect_denied = False
                    for ow in overwrites:
                        if str(ow.get('id')) == GUILD and ow.get('type') == 0:
                            deny = int(ow.get('deny', '0'))
                            if deny & (1 << 20):
                                connect_denied = True
                    status = "DENIED" if connect_denied else "OK"
                    print(f"    #{name} ({cid}) [{status}]")
                break
    else:
        print(f"{uname}: guilds API {r2.status_code}")
