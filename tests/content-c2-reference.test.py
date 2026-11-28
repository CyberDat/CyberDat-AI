#!/usr/bin/env python3
"""Execute the approved reference verbatim and compare decisions/codes with PHP, not PHP expectations."""
import json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(__file__).resolve().parents[1]
doc=(root/'docs/content-agent-c2/FACTS2-REVIEW.md').read_text()
reference=doc.split('```python\n',1)[1].split('\n```',1)[0]
with tempfile.TemporaryDirectory(prefix='c2-reference-') as directory:
    path=pathlib.Path(directory)/'reference.py';path.write_text(reference+'\n')
    expected=json.loads(subprocess.check_output([sys.executable,str(path),str(root)],text=True))
actual=json.loads(subprocess.check_output(['php',str(root/'tests/content-c2-facts.test.php')],text=True))
left={x['id']:(x['actual'],x['code']) for x in expected['vectors']}
right={x['id']:(x['actual'],x['code']) for x in actual['vectors']}
assert len(left)==len(right)==114 and left==right
assert expected['vector_matches']==114 and actual['matches']==114
assert all(x['actual']=='PASS' for x in expected['cycle_fields']+expected['schema_positive_documents'])
assert all(x['ordinary_pass'] and x['marked_requires_evidence'] for x in expected['caps_entries'])
print('PASS: 114/114 PHP decisions and codes equal the unchanged FACTS2-REVIEW reference; cycle and caps precedence pass.')
