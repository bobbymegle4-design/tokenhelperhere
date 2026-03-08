"""Test the live Railway server - login, start voice, check logs, stop."""
import requests, time, json, sys

BASE = 'https://discordmanager.lol'
GUILD = '1472050464659865742'

s = requests.Session()

# 1. Login
print("[1] Logging in...")
r = s.post(f'{BASE}/login', data={'username': 'admin', 'password': 'admin'}, allow_redirects=True)
print(f"    Status: {r.status_code}, URL: {r.url}")
print(f"    Cookies: {list(s.cookies.keys())}")

# 2. Check tokens
print("[2] Checking tokens...")
r2 = s.get(f'{BASE}/1/tokens_json')
print(f"    Status: {r2.status_code}")
if r2.status_code != 200:
    print(f"    ERROR: {r2.text[:200]}")
    sys.exit(1)

d = r2.json()
valid = d.get('valid', [])
print(f"    Valid tokens: {len(valid)}")
for t in valid[:5]:
    print(f"    - {t.get('username', '?')}")

if not valid:
    print("    No valid tokens, can't test voice")
    sys.exit(1)

# 3. Start voice join (auto-detect channels)
print(f"\n[3] Starting voice join on guild {GUILD}...")
r3 = s.post(f'{BASE}/1/action', json={
    'action': 'join_voice',
    'guild_id': GUILD,
    'channel_id': '',  # auto-detect
    'token_limit': '5'  # limit to 5 for testing
})
print(f"    Status: {r3.status_code}")
print(f"    Response: {r3.json()}")

# 4. Poll logs for 40 seconds, printing each batch
print("\n[4] Polling logs (40s)...")
log_idx = 0
seen_running = False
start = time.time()
while time.time() - start < 40:
    r4 = s.get(f'{BASE}/1/action_logs?action=join_voice&since={log_idx}')
    if r4.status_code == 200:
        j = r4.json()
        logs = j.get('logs', [])
        running = j.get('running', False)
        stats = j.get('stats', {})
        
        if running:
            seen_running = True
        
        for l in logs:
            ts = l.get('ts', '')
            text = l.get('text', '')
            tag = l.get('tag', 'white')
            print(f"    [{ts}] ({tag}) {text}")
        
        log_idx += len(logs)
        
        if not running and seen_running:
            print(f"\n    === FINISHED === Stats: {stats}")
            break
    
    time.sleep(0.15)  # Match poll interval

# 5. If still running, send stop
print(f"\n[5] Checking if still running...")
r5 = s.get(f'{BASE}/1/action_logs?action=join_voice&since={log_idx}')
if r5.status_code == 200:
    j5 = r5.json()
    if j5.get('running'):
        print("    Still running, sending stop...")
        r6 = s.post(f'{BASE}/1/action', json={'action': 'stop', 'target': 'join_voice'})
        print(f"    Stop response: {r6.json()}")
        # Wait a bit and check final logs
        time.sleep(3)
        r7 = s.get(f'{BASE}/1/action_logs?action=join_voice&since={log_idx}')
        if r7.status_code == 200:
            j7 = r7.json()
            for l in j7.get('logs', []):
                print(f"    [{l.get('ts','')}] ({l.get('tag','')}) {l.get('text','')}")
            print(f"    Final stats: {j7.get('stats', {})}")
            print(f"    Running: {j7.get('running')}")
    else:
        print("    Already finished")
        # Print remaining logs
        for l in j5.get('logs', []):
            print(f"    [{l.get('ts','')}] ({l.get('tag','')}) {l.get('text','')}")
        print(f"    Stats: {j5.get('stats', {})}")

print("\n[DONE]")
