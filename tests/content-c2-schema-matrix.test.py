#!/usr/bin/env python3
"""Generate missing/null mutations from normative valid wire examples, not PHP expectations."""
import copy, hashlib, json, pathlib, subprocess, sys
from urllib.parse import urljoin
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

R=pathlib.Path(__file__).resolve().parents[1]
N=R/'schemas/content-agent-c2/v2.3'
resources=[]
for path in (R/'schemas/content-agent-c2').rglob('*.schema.json'):
    value=json.loads(path.read_text());resources.append((value['$id'],Resource.from_contents(value)))
registry=Registry().with_resources(resources)
def validator(name):
    file,_,fragment=name.partition('#');schema=json.loads((N/file).read_text())
    return Draft202012Validator({'$ref':schema['$id']+('#'+fragment if fragment else '')},registry=registry,format_checker=FormatChecker())
documents={uri:resource.contents for uri,resource in resources}
covered=set();declared=set()
def inventory(uri,node,pointer=''):
    if not isinstance(node,dict):return
    for key in node.get('properties',{}):declared.add((uri,pointer,key))
    for key,value in node.items():
        if key in ['if','then','else','not']:continue
        if isinstance(value,dict):
            for k,v in value.items():inventory(uri,v,pointer+'/'+key+'/'+k)
        elif isinstance(value,list):
            for i,v in enumerate(value):inventory(uri,v,pointer+'/'+key+'/'+str(i))
for file in N.glob('*.schema.json'):
    doc=json.loads(file.read_text());inventory(doc['$id'],doc)
def at(uri,pointer):
    v=documents[uri]
    for key in pointer.split('/')[1:]:v=v[int(key)] if isinstance(v,list) else v[key.replace('~1','/').replace('~0','~')]
    return v
def paths(uri,pointer,value,base=()):
    schema=at(uri,pointer)
    if not isinstance(schema,dict):return
    if '$ref' in schema:
        full=urljoin(uri,schema['$ref']);target,_,fragment=full.partition('#')
        yield from paths(target,fragment,value,base)
    for keyword in ['allOf','anyOf','oneOf']:
        for i,branch in enumerate(schema.get(keyword,[])):
            yield from paths(uri,pointer+'/'+keyword+'/'+str(i),value,base)
    if isinstance(value,dict):
        for key in schema.get('properties',{}):
            covered.add((uri,pointer,key));path=base+(key,);yield path
            if key in value:yield from paths(uri,pointer+'/properties/'+key,value[key],path)
        if isinstance(schema.get('additionalProperties'),dict):
            for key in value:
                if key not in schema.get('properties',{}):yield from paths(uri,pointer+'/additionalProperties',value[key],base+(key,))
    elif isinstance(value,list):
        for i,item_schema in enumerate(schema.get('prefixItems',[])):
            if i<len(value):yield from paths(uri,pointer+'/prefixItems/'+str(i),value[i],base+(i,))
        if isinstance(schema.get('items'),dict):
            shapes=set()
            for i,item in enumerate(value):
                if i<len(schema.get('prefixItems',[])):continue
                shape=tuple(sorted(item)) if isinstance(item,dict) else type(item).__name__
                if shape in shapes:continue
                shapes.add(shape);yield from paths(uri,pointer+'/items',item,base+(i,))
def mutate(value,path,operation):
    value=copy.deepcopy(value);parent=value
    for key in path[:-1]:parent=parent[key]
    if operation=='missing':parent.pop(path[-1],None)
    else:parent[path[-1]]=None
    return value
seen=set();vectors=[];expected=[];coverage=set()
seeds=[c for c in json.loads((N/'examples.schema-cases.json').read_text())['cases'] if c['valid']]
for c in json.loads((R/'schemas/content-agent-c2/v2.4/examples.wake-cases.json').read_text())['cases']:
    if c['protocol']=='2.3' and c['valid']:seeds.append({'id':'wake/'+c['id'],'schema':'status.schema.json#/$defs/request','instance':c['request']})
for seed in seeds:
    validate=validator(seed['schema']);assert validate.is_valid(seed['instance']),seed['id']
    file,_,fragment=seed['schema'].partition('#');uri=json.loads((N/file).read_text())['$id']
    for path in paths(uri,fragment,seed['instance']):
        for operation in ['missing','null']:
            value=mutate(seed['instance'],path,operation)
            key=(seed['schema'],hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest())
            if key in seen:continue
            seen.add(key);coverage.add((seed['schema'],tuple('*' if isinstance(k,int) else k for k in path),operation))
            id=seed['id']+'/'+operation+'/'+'/'.join(map(str,path))
            vectors.append({'id':id,'kind':'schema','schema':seed['schema'],'instance':value})
            expected.append(('PASS',None) if validate.is_valid(value) else ('REJECT','INVALID_SCHEMA'))
failures=[];actual_count=0
for start in range(0,len(vectors),16):
    chunk=vectors[start:start+16]
    p=subprocess.run(['php',str(R/'tests/content-c2-v31-policy.test.php')],input=json.dumps(chunk),text=True,capture_output=True,cwd=R)
    if p.returncode:raise RuntimeError(p.stderr)
    actual=json.loads(p.stdout);assert len(actual)==len(chunk);actual_count+=len(actual)
    for row,want in zip(actual,expected[start:start+16]):
        if (row['actual'],row['code'])!=want:failures.append({'id':row['id'],'expected':want,'actual':row})
print(json.dumps({'status':'PASS' if not failures and not declared-covered else 'FAIL','generated_vectors':len(vectors),'PHP_vectors':actual_count,'field_operation_coverage':len(coverage),'valid_seeds':len(seeds),'declared_fields':len(declared),'covered_declared_fields':len(declared & covered),'uncovered_fields':sorted(declared-covered),'failures':failures},indent=2))
sys.exit(bool(failures or declared-covered))
