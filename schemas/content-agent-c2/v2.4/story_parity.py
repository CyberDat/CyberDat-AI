"""Public replay with the exact worker document and a fresh, synthetic transport envelope."""
import copy,json,pathlib
ROOT=pathlib.Path(__file__).parent

def cases():
 cycle=json.loads((ROOT/'example.story-cycle.json').read_text())
 worker=json.loads((ROOT/'examples.worker-replay.json').read_text())
 base=cycle['complete']['result']
 assert base==json.loads((ROOT/'example.story.json').read_text())['result']
 result=dict(base,document=worker['document'],provenance=worker['provenance'])
 if worker['warnings']:result['warnings']=worker['warnings']
 yield 'public-cycle',base,'PASS'
 yield 'worker/b8fd098',result,'PASS'
 for i,b in enumerate(result['document']['fact_bindings']):
  fact=next(f for f in cycle['claim_response']['job']['input']['evidence_snapshot']['fact_ledger'] if f['id']==b['fact_id'])
  for j in range(len(fact['locations'])+1):
   test=copy.deepcopy(result)
   test['document']['fact_bindings'][i]['location_index']=j
   yield f'worker/location/{i}/{j}',test,'PASS' if j<len(fact['locations']) else 'UNBOUND_FACT'
  test=copy.deepcopy(result)
  del test['document']['fact_bindings'][i]
  yield f'worker/missing/{i}',test,'UNBOUND_FACT'
  test=copy.deepcopy(result)
  test['document']['fact_bindings'][i]['end']-=1
  yield f'worker/span/{i}',test,'UNBOUND_FACT'
