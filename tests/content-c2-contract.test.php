<?php
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('CDCA_C2_ISOLATED_TEST',true);
$plugin=__DIR__.'/../wp-content/plugins/cyberdat-content';
foreach(['error','json','unicode','schema','facts','config','snapshot','input','result'] as $m){require_once $plugin.'/includes/c2/'.$m.'.php';}
$schema=new CDCA_C2_Schema();$facts=new CDCA_C2_Facts($schema->caps());
$root=__DIR__.'/../schemas/content-agent-c2/';$suite=json_decode(file_get_contents($root.'examples.schema-cases.json'));$cycle=json_decode(file_get_contents($root.'examples.cycle.json'));$rows=[];
function check(string $id,callable $f,?string $expect=null): void {global $rows;$actual=null;try{$f();}catch(CDCA_C2_Error $e){$actual=$e->getMessage();}$rows[]=['id'=>$id,'code'=>$actual,'pass'=>$actual===$expect];}
foreach($suite->cases as $c){check('schema/'.$c->id,fn()=>$schema->validate($c->schema,$c->instance),$c->valid?null:'INVALID_SCHEMA');}
foreach(['status','claim','heartbeat','complete'] as $action){foreach(['','_response'] as $suffix){check('cycle/'.$action.$suffix,fn()=>$schema->validate($action.'.schema.json#/$defs/'.($suffix===''?'request':'response'),$cycle->{$action.$suffix}));}}
$input=$cycle->claim_response->job->input;$hash=$cycle->claim_response->job->input_sha256;$now=strtotime($cycle->complete->result->provenance->completed_at);
check('semantic/cycle-input-hash',fn()=>CDCA_C2_Error::need(CDCA_C2_JSON::hash($input)===$hash,'INPUT_CHANGED'));
check('semantic/cycle-snapshot',fn()=>(new CDCA_C2_Snapshot($schema,$facts))->validate($input->evidence_snapshot,true));
check('semantic/cycle-result',fn()=>CDCA_C2_Result::validate($cycle->complete->result,$input,$hash,$schema,$facts,$now));
check('snapshot/project-legacy-lineage',function()use($input,$now,$schema,$facts){
 $source=$input->evidence_snapshot->sources[0];$fragment=$source->fragments[0];$legacy=['schema'=>'cyberdat-content-brief/2','is_test'=>false,'template'=>'news','editorial_guidance'=>['Summarize only supplied evidence.'],'sufficiency'=>['generation_allowed'=>true,'allowed_format'=>'news_brief'],'evidence'=>['subject'=>$input->brief->subject,'sources'=>[['id'=>'S1','url'=>$source->url,'publisher'=>$source->publisher,'title'=>$source->title,'authors'=>[],'published'=>$source->published_at,'source_updated'=>null,'content_hash'=>$source->content_sha256,'content'=>['level'=>'summary','content_truncated'=>false]]],'fragments'=>[['source_id'=>'S1','text'=>$fragment->text,'evidence_type'=>'official_excerpt','locator'=>'synthetic','verification_status'=>'human_reviewed']]]];
 $annotations=[];foreach(array_slice($input->evidence_snapshot->fact_ledger,0,2) as $f){$a=(array)$f->locations[0];$a['kind']='name';$a['name_type']=$f->name_type;$annotations[]=$a;}
 $config=new CDCA_C2_Config(['enabled'=>false,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'fixture','lease_secret'=>str_repeat('0',64),'models'=>array_map(fn($m)=>(array)$m,$input->generation->allowed_models)]);
 $projected=CDCA_C2_Input::build(['is_test'=>0,'status'=>'queued','id'=>7,'revision'=>2],$legacy,$config,$schema,$facts,'00000000-0000-4000-8000-000000000777',$now,$annotations);
 CDCA_C2_Error::need($projected->job_id===7&&$projected->revision===2&&$projected->evidence_snapshot->sources[0]->content_sha256===$source->content_sha256&&hash_equals(CDCA_C2_JSON::hash($projected->evidence_snapshot),$projected->evidence_sha256),'INPUT_CHANGED');
});
foreach($suite->semantic_cases as $c){check('semantic/'.$c->id,function()use($c,$input,$hash,$schema,$facts,$now){$schema->validate($c->schema,$c->instance);if($c->schema==='job.schema.json'){CDCA_C2_Error::need(hash_equals(CDCA_C2_JSON::hash($c->instance->input),$c->instance->input_sha256),'INPUT_CHANGED');}else{CDCA_C2_Result::validate($c->instance,$input,$hash,$schema,$facts,$now);}},$c->semantic_code);}
check('json/duplicate',fn()=>CDCA_C2_JSON::decode('{"a":1,"a":2}'),'INVALID_JSON');
check('json/escaped-duplicate',fn()=>CDCA_C2_JSON::decode('{"a":1,"\\u0061":2}'),'INVALID_JSON');
check('json/bom',fn()=>CDCA_C2_JSON::decode("\xEF\xBB\xBF{}"),'INVALID_JSON');
check('json/depth',fn()=>CDCA_C2_JSON::decode(str_repeat('[',34).'0'.str_repeat(']',34)),'INVALID_JSON');
check('json/unsafe-integer',fn()=>CDCA_C2_JSON::decode('{"n":9007199254740992}'),'INVALID_JSON');
check('json/rounded-integer',fn()=>CDCA_C2_JSON::decode('{"n":1.0000000000000001}'),'INVALID_SCHEMA');
check('json/rounded-temperature',fn()=>CDCA_C2_JSON::decode('{"n":0.30000000000000001}'),'INVALID_SCHEMA');
check('json/exact-exponent',fn()=>CDCA_C2_Error::need(CDCA_C2_JSON::canonical(CDCA_C2_JSON::decode('{"n":3e-1}'))==='{"n":0.3}','INVALID_JSON'));
check('unicode/hangul-comparison',fn()=>CDCA_C2_Error::need(CDCA_C2_Unicode::comparison("\u{AC00}\u{11A8}")[0]==="\u{AC01}",'INPUT_CHANGED'));
check('unicode/unassigned15-reject',fn()=>CDCA_C2_Unicode::normalize("\u{1C89}"),'UNSUPPORTED_FACT_FORMAT');
check('facts/error-order-name-before-number',fn()=>$facts->checkField('The vendor UnknownProduct has 987654 deployments.',$input->evidence_snapshot->fact_ledger,[]),'UNKNOWN_NAME');
check('facts/error-order-binding-before-later-fact',fn()=>$facts->checkField('VectorGate has 987654 deployments.',$input->evidence_snapshot->fact_ledger,[]),'UNBOUND_FACT');
check('jcs/types',function(){CDCA_C2_Error::need(CDCA_C2_JSON::canonical(CDCA_C2_JSON::decode('{"b":1.0,"a":true}'))==='{"a":true,"b":1}','INPUT_CHANGED');});
// Mutations are separate from the frozen normative examples.
$mutations=[
 'novel-fact'=>['FACT_NOT_IN_EVIDENCE',static function($r){$r->document->summary='There are 987654 deployments.';}],
 'markup'=>['ACTIVE_CONTENT',static function($r){$r->document->summary='<script>run</script>';}],
 'bearer'=>['CREDENTIAL_LIKE_TEXT',static function($r){$r->provenance->worker_version='Bearer synthetic';}],
 'raw-model-response'=>['INVALID_SCHEMA',static function($r){$r->raw_response='not accepted';}],
 'prompt'=>['INVALID_SCHEMA',static function($r){$r->prompt='not accepted';}],
 'digest'=>['MODEL_NOT_ALLOWED',static function($r){$r->provenance->model_digest='sha256:'.str_repeat('0',64);}],
 'clock'=>['INVALID_PROVENANCE',static function($r){$r->provenance->completed_at='2026-11-27T15:00:00Z';}],
 'stage'=>['INVALID_PROVENANCE',static function($r){$r->provenance->calls[0]->stage='verify';}],
 'tokens'=>['INVALID_PROVENANCE',static function($r){$r->provenance->tokens->input=1;}],
 'call-parameters'=>['INVALID_PROVENANCE',static function($r){$r->provenance->calls[0]->parameters->temperature=0.5;}],
 'unknown-source'=>['UNBOUND_FACT',static function($r){$r->document->sources[0]->source_id='S20';}],
 'wrong-fragment'=>['UNBOUND_FACT',static function($r){$r->document->sources[0]->fragment_ids=['E199'];}],
 'unsorted-bindings'=>['UNBOUND_FACT',static function($r){$r->document->fact_bindings=array_reverse($r->document->fact_bindings);}],
];
foreach($mutations as $id=>[$code,$mutate]){check('mutation/'.$id,function()use($cycle,$mutate,$input,$hash,$schema,$facts,$now){$r=unserialize(serialize($cycle->complete->result));$mutate($r);CDCA_C2_Result::validate($r,$input,$hash,$schema,$facts,$now);},$code);}
check('provenance/backup-full-restart',function()use($cycle,$input,$hash,$schema,$facts,$now){
 $r=unserialize(serialize($cycle->complete->result));$p=$r->provenance;$failed=clone $p->calls[0];$failed->outcome='timeout';$failed->duration_ms=0;$failed->tokens=CDCA_C2_JSON::object(['input'=>null,'output'=>null,'unavailable_reason'=>'not_reported']);$calls=[$failed];
 foreach($p->calls as $c){$c->index++;$c->model='qwen3.8:27b';$c->model_digest=$input->generation->allowed_models[1]->digest;$calls[]=$c;}$p->model='qwen3.8:27b';$p->model_digest=$input->generation->allowed_models[1]->digest;$p->calls=$calls;$p->fallback_reason='primary_timeout';$p->tokens=clone $failed->tokens;CDCA_C2_Result::validate($r,$input,$hash,$schema,$facts,$now);
});
foreach(json_decode(file_get_contents($plugin.'/resources/c2/manifest.json'),true)['files'] as $file=>$sha){check('pinned/'.$file,fn()=>CDCA_C2_Error::need(hash_file('sha256',$root.$file)===$sha&&hash_file('sha256',$plugin.'/resources/c2/'.$file)===$sha,'INPUT_CHANGED'));}
$bad=array_values(array_filter($rows,fn($r)=>!$r['pass']));echo json_encode(['total'=>count($rows),'pass'=>count($rows)-count($bad),'fail'=>$bad,'checks'=>$rows],JSON_PRETTY_PRINT)."\n";exit($bad?1:0);
