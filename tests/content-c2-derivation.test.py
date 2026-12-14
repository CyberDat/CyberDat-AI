import pathlib,json,subprocess,importlib.util,itertools,sys
R=pathlib.Path(__file__).resolve().parents[1];N=R/'schemas/content-agent-c2/v2.4';spec=importlib.util.spec_from_file_location('d',N/'derivation_reference.py');d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)
cases=json.loads((N/'examples.derivation-cases.json').read_text())['cases']
for av,ac,pr,ui,s,c,i,a in itertools.product('NALP','LH','NLH','NR','UC','HLN','HLN','HLN'):
 v=f'CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}';cases.append(dict(id='base-matrix/'+v,kind='vector',args={'vector':v},expect=d.vector(v)))
fail=[]
for case in cases:
 k=case['kind'];kw=case['args'];value=getattr(d,k)(**kw) if k!='vector' else d.vector(kw['vector'])
 if value!=case['expect']:fail.append((case['id'],'reference',value,case['expect']))
for pos in range(0,len(cases),80):
 c=cases[pos:pos+80];p=subprocess.run(['php','tests/content-c2-derivation.test.php'],cwd=R,input=json.dumps(c),text=True,capture_output=True);assert p.returncode==0,p.stderr
 for case,out in zip(c,json.loads(p.stdout)):
  if out!=case['expect']:fail.append((case['id'],'php',out,case['expect']))
print(json.dumps({'status':'FAIL' if fail else 'PASS','vectors':len(cases),'cvss_base_matrix':2592,'failures':fail},indent=2));sys.exit(bool(fail))
