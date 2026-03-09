import re
with open('server.py', 'r', encoding='utf-8') as f:
    src = f.read()
idx = src.index("'''<!DOCTYPE")
start = idx + 3
end = src.index("'''", start)
raw = src[start:end]
lines = raw.split('\n')
print(f'{len(lines)} lines in template')
issues = 0
for i, line in enumerate(lines, 1):
    if '\\n' in line and '\\\\n' not in line:
        if '/g' in line or 'replace(' in line or 'RegExp' in line:
            print(f'  REGEX-N line {i}: {line.strip()[:120]}')
            issues += 1
    if '\\{' in line and '\\\\{' not in line:
        print(f'  BRACE line {i}: {line.strip()[:120]}')
        issues += 1
if issues == 0:
    print('No escape issues found')
else:
    print(f'{issues} potential issues')
