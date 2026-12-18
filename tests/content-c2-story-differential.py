"""Full, public document differential test. All mutations run in both native validators."""
from pathlib import Path
import copy, functools, json, subprocess, sys
root=Path(__file__).resolve().parents[1]
n=root/'schemas/content-agent-c2/v2.4'
sys.path.insert(0,str(n))
import story_reference as oracle
import story_parity
# Memoize the pure NFC offset transform for repeated, unchanged public paragraphs.
atoms=oracle._load_atoms()
atoms.comparison=functools.lru_cache(maxsize=512)(atoms.comparison)
oracle._load_atoms=lambda:atoms

def corpus():
    base=json.loads((n/'example.story.json').read_text())
    yield 'example.story',base
    for name,r,_ in story_parity.cases():
        yield name,dict(base,result=r)
    for case in json.loads((n/'examples.document-cases.json').read_text())['cases']:
        yield case['id'],oracle.materialize(case)

def variants(x):
    d=x['result']['document']
    yield 'original',x
    for label,phrase in [
        ('already','already exploited'),('actively','actively under attack'),
        ('known','known exploited'),('wild','This is being exploited in the wild.'),
        ('severity','critical'),('sentence','already secured. This is an exploit'),
        ('newline','already secured.\nThis is an exploit'),('question','already secured? Attack'),
        ('quotes','“Your local guide”'),('numeric','77'),('version','11.4.14'),
        ('name','Northstar Labs'),('name-marker','called FortiGate'),
        ('empty','users should remain vigilant'),('url','https://invalid.example'),
        ('unknown-slot','{{missing}}'),('unbound','[99]'),('invisible','\u200b')]:
        y=copy.deepcopy(x)
        y['result']['document']['hook']=d['hook']+' '+phrase
        yield label,y
    if 'cover_line' in d:
        for label,phrase in [('name','Northstar Labs'),('version','11.4.14'),('numeric','77'),('actively','actively exploited'),('sentence','already secured. This is an exploit'),('markup','<script>'),('invisible','\u200b'),('orphan','[99]')]:
            y=copy.deepcopy(x)
            y['result']['document']['cover_line']='The check '+phrase+' [1]'
            yield 'cover-line-'+label,y
    y=copy.deepcopy(x)
    a=y['result']['document']['what_happened']
    a[0]['text']=a[0]['text']+' '+y['result']['document']['hook'].split('.')[0]+'.'
    yield 'move-sentence',y
    y=copy.deepcopy(x)
    a=y['result']['document']['what_it_is'][0]
    a['text']='Your Northstar Labs team. '+a['text']
    yield 'explainer-name',y
    y=copy.deepcopy(x)
    y['result']['document']['what_this_means']['text']+=' “Imagine 7.”'
    yield 'scenario-number',y
    for key in ('attributions','fact_bindings'):
        if d[key]:
            y=copy.deepcopy(x)
            y['result']['document'][key].append(dict(d[key][0],field='/missing'))
            yield 'orphan-'+key,y
    y=copy.deepcopy(x)
    body=y['result']['document']['what_happened']
    body[0]['text']='The installer was already secured. This is being exploited in the wild. [1]'
    yield 'vendor-quote',y

def run(batch):
    proc=subprocess.run(['php','tests/content-c2-story.test.php'],cwd=root,text=True,
        input=json.dumps(batch,ensure_ascii=False),capture_output=True,check=True)
    if proc.stderr:raise AssertionError(proc.stderr[:500])
    out=json.loads(proc.stdout)
    assert len(out)==len(batch)
    for v,res in zip(batch,out):
        assert v['id']==res['id']
        if v['expect']!=res['actual']:
            errors.append((v['id'],v['expect'],res['actual'],res['field']))
errors=[];batch=[];seeds=total=0
# Pin actual decisions too. Agreement on a false rejection must not pass.
vendor=[]
for variant,verdict in [('supported','PASS'),('missing','CITATION_UNSUPPORTED'),('unrelated','CITATION_UNSUPPORTED'),('truncated','CITATION_UNSUPPORTED')]:
    x=json.loads((n/'example.story.json').read_text())
    d=x['result']['document']
    text='The access issue affects an installer that was already secured. This is being exploited in the wild.'
    item=d['what_happened'][0]
    item['text']=item['text'].replace('[1]',text+' [2]')
    src=next(s for s in x['input']['evidence_snapshot']['sources'] if s['id']=='S2')
    assert src['role']=='vendor_advisory'
    src['content_truncated']=variant=='truncated'
    evidence=item['text'].replace('[2]','')
    no_proof=evidence.replace('This is being exploited in the wild.','The report describes a possible exploit in the wild.')
    src['fragments'].append(dict(id='E201',text=evidence if variant in ('supported','truncated') else no_proof))
    if variant=='unrelated':src['fragments'].append(dict(id='E202',text=evidence))
    d['sources'][1]['fragment_ids'].append('E201')
    d['attributions'][1].update(source_id='S2',marker=2,fragment_ids=['E201'])
    try:actual=oracle.validate_document(x['result'],x['input'])
    except ValueError as e:actual=str(e)
    assert actual==verdict,(variant,actual,verdict)
    vendor.append(dict(kind='document',id='vendor-proof/'+variant,expect=verdict,**x))
run(vendor)
assert not errors,errors[:4]
print('Full vendor evidence regression PASS',len(vendor),flush=True)
for name,x in corpus():
    seeds+=1
    for label,y in variants(x):
        try:verdict=oracle.validate_document(y['result'],y['input'])
        except ValueError as e:verdict=str(e)
        batch.append(dict(kind='document',id=name+'/'+label,input=y['input'],result=y['result'],expect=verdict))
        total+=1
        if len(batch)==32:
            run(batch);batch=[]
            if total%320==0:print(total,len(errors),errors[:1],flush=True)
if batch:run(batch)
print(json.dumps(dict(seeds=seeds,total=total,mismatches=len(errors),first=errors[:30]),indent=2))
if errors:raise SystemExit(1)
