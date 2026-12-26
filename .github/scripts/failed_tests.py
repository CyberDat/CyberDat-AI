"""failed_tests.py LOG : every failed test of a unittest log as an annotation with its whole traceback (read without signing in)."""
import re
import sys

text = open(sys.argv[1], encoding='utf-8', errors='replace').read()
blocks = re.findall(r'(?ms)^=+\n((?:FAIL|ERROR): .*?)(?=^=+\n(?:FAIL|ERROR): |^-+\nRan )', text)
for block in blocks[:9]:
    name, _nl, rest = block.partition('\n')
    rest = rest if len(rest) < 3500 else rest[:900] + '\n...\n' + rest[-2500:]
    print('::error title=%s::%s' % (name[:180].replace(':', '%3A').replace(',', '%2C'), rest.replace('%', '%25').replace('\r', '').replace('\n', '%0A')))
print('%d blocks' % len(blocks))
