import re, json, sys
sys.path.insert(0, '.')
import server

page = server._DASHBOARD_PAGE
page = page.replace('{{IDENTIFIER}}', 'test123')
page = page.replace('{{USERNAME}}', 'admin')
page = page.replace('{{VALID_COUNT}}', '201')
page = page.replace('{{INVALID_COUNT}}', '63')
page = page.replace('{{NITRO_COUNT}}', '4')
page = page.replace('{{BILLING_COUNT}}', '8')
td = json.dumps({"valid": [], "invalid": []})
page = page.replace('{{TOKEN_DATA_JSON}}', td)
sj = json.dumps([{"server_int": 1, "guild_name": "Test", "guild_id": "123", "verify_role_id": "456", "member_count": 100}])
page = page.replace('{{SERVERS_JSON}}', sj)
page = page.replace('{{SERVER_COUNT}}', '1')
page = page.replace('{{CFG_WEBHOOK}}', '')
page = page.replace('{{CFG_DM_MESSAGE}}', '')

remaining = re.findall(r'\{\{[^}]+\}\}', page)
if remaining:
    print('REMAINING PLACEHOLDERS:', remaining)

m = re.search(r'<script>(.*?)</script>', page, re.DOTALL)
if m:
    js = m.group(1)
    with open('_debug_js.js', 'w', encoding='utf-8') as f:
        f.write(js)
    with open('_debug_page.html', 'w', encoding='utf-8') as f:
        f.write(page)
    print(f'JS: {len(js)} chars, Page: {len(page)} chars')
else:
    print('No script tag found!')
