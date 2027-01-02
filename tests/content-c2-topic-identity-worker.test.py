"""The jobs the new server code freezes, read by the job check of the worker that runs on our own computer (b9e5b73, taken from git).
Protocol 2.5 did not change, so this worker has to take every one of them. Synthetic jobs of content-c2-auto-store.test.php, no network.
content-c2-topic-identity-worker.test.py DIR (written there with CDCA_TI_INPUTS=DIR)"""
import io,json,pathlib,subprocess,sys,tarfile,tempfile
R=pathlib.Path(__file__).resolve().parents[1];WORKER='b9e5b735ce16c321ce8003b877079f090273e61b'
files=sorted(pathlib.Path(sys.argv[1]).glob('*.json'));assert len(files)>=10,'no jobs: '+sys.argv[1]
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
 data=subprocess.run(['git','-C',str(R),'-c','core.autocrlf=false','archive',WORKER,'workers/content-c2','schemas/content-agent-c2'],capture_output=True,check=True).stdout
 tarfile.open(fileobj=io.BytesIO(data)).extractall(tmp,filter='data');sys.path.insert(0,tmp+'/workers/content-c2')
 from c2worker.jsonutil import sha256_jcs
 from c2worker.schemas import Schemas
 from c2worker.story_check import validate_job25
 from c2worker.story_contract import Contract
 S,C=Schemas(revision='2.5'),Contract();lease=json.loads((R/'schemas/content-agent-c2/v2.4/example.story-cycle.json').read_text(encoding='utf-8'))['claim_response']['job']['lease']
 entries,drupal,trellix=set(),0,0
 for path in files:
  inp=json.loads(path.read_text(encoding='utf-8'));job={'schema':'cyberdat-content-job/2.5','protocol':'2.5','input':inp,'input_sha256':sha256_jcs(inp),'lease':lease}
  sources=inp['evidence_snapshot']['sources'];here={(s.get('origin') or {}).get('registry_entry') for s in sources};entries|=here
  if 'trellix' in here or any((s.get('origin') or {}).get('independence_group')=='trellix' for s in sources):
   # The row this worker does not have. That is why the server holds these topics back (CNA_WAITS_FOR_WORKER).
   trellix+=1
   try:validate_job25(job,S,C)
   except Exception as e:assert 'SOURCE_ORIGIN_INVALID' in str(e),e
   else:raise SystemExit('this worker knows Trellix: take waits_for_worker away')
   continue
  validate_job25(job,S,C)
  for s in sources:
   if s['role']=='cyberdat_context' and s['context_provenance']['key']=='drupal-core':
    drupal+=1;assert not {'check_exposure','after_patching'}&set(s['context_provenance']['field_map'].values()) and 'install.php' not in json.dumps(s),'the advice about the installer'
assert trellix==1 and drupal and {'cve-program','github-advisory'}<=entries,(trellix,drupal,entries)
print(json.dumps({'status':'PASS','jobs':len(files),'drupal':drupal,'held_back':trellix,'worker':WORKER}))
