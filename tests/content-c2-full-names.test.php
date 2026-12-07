<?php
/** Source-bound complete names, longest aliases and independent server validation. No live database. */
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');
define('CDCA_C2_ISOLATED_TEST',true);
$plugin=__DIR__.'/../wp-content/plugins/cyberdat-content';
foreach(['error','json','unicode','schema','facts','snapshot','result'] as $m){require $plugin.'/includes/c2/'.$m.'.php';}
require __DIR__.'/lib/content-c2-prepared-fixture.php';
$schema=new CDCA_C2_Schema();$facts=new CDCA_C2_Facts($schema->caps());$builder=new CDCA_C2_Snapshot($schema,$facts);
$cycle=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/examples.cycle.json'));
$name='Microsoft Azure API Management';$checks=[];
function fullCheck(string $id,bool $ok): void {global $checks;$checks[$id]=$ok;if(!$ok){throw new RuntimeException('FAIL '.$id);}}
function annotations(string $pointer,string $text,array $names, string $sid='S1'): array {
    $out=[];foreach($names as [$alias,$type]){$start=mb_strpos($text,$alias);if($start===false){throw new RuntimeException('Synthetic annotation absent.');}$out[]=['source_id'=>$sid,'pointer'=>$pointer,'start'=>$start,'end'=>$start+mb_strlen($alias),'kind'=>'name','name_type'=>$type];}return $out;
}
function legacy(string $title,string $fragment): array {
    return ['schema'=>'cyberdat-content-brief/2','is_test'=>false,'sufficiency'=>['generation_allowed'=>true],
        'evidence'=>['sources'=>[['id'=>'S1','url'=>'https://example.invalid/advisory','publisher'=>'synthetic publisher','title'=>$title,'authors'=>[],'published'=>null,'source_updated'=>null,'content_hash'=>hash('sha256',$fragment),'content'=>['level'=>'summary','content_truncated'=>false]]],
            'fragments'=>[['source_id'=>'S1','text'=>$fragment,'evidence_type'=>'official_excerpt','locator'=>'synthetic','verification_status'=>'human_reviewed']]]];
}
function project(array $legacy,array $annotations): stdClass {global $builder;[$legacy,$annotations]=c2_prepared_fixture($legacy,$annotations);return $builder->project($legacy,'00000000-0000-4000-8000-000000000444',1795860000,$annotations);}
function names(stdClass $s): array {return array_values(array_filter($s->fact_ledger,static fn($f)=>$f->kind==='name'));}
function findName(stdClass $s,string $value): ?stdClass {foreach(names($s) as $f){if($f->canonical===CDCA_C2_Facts::canonical('name',$value)){return $f;}}return null;}
$legacy=legacy($name.' requires review.','review the '.$name.' advisory.');
$parts=[['Microsoft Azure','company'],['Azure API Management','product']];
$a=array_merge(annotations('/sources/0/title',$legacy['evidence']['sources'][0]['title'],$parts),annotations('/sources/0/fragments/0/text',$legacy['evidence']['fragments'][0]['text'],$parts));
$copy=serialize([$legacy,$a]);$snapshot=project($legacy,$a);$whole=findName($snapshot,$name);
fullCheck('exact-full-union-created',$whole!==null&&$whole->aliases===[$name]);
fullCheck('component-aliases-retained',count(names($snapshot))===3&&findName($snapshot,'Microsoft Azure')!==null&&findName($snapshot,'Azure API Management')!==null);
fullCheck('product-type-retained',$whole->name_type==='product');
fullCheck('title-and-fragment-locations',count($whole->locations)===2);
fullCheck('source-and-annotations-unchanged',serialize([$legacy,$a])===$copy);
foreach($whole->locations as $i=>$loc){$s=CDCA_C2_Snapshot::pointer($snapshot,$loc->pointer);fullCheck('exact-union-location-'.$i,mb_substr($s,$loc->start,$loc->end-$loc->start)===$name);}
$text='review the '.$name.' advisory.';$start=mb_strpos($text,$name);
$spans=$facts->checkField($text,$snapshot->fact_ledger,[CDCA_C2_JSON::object(['field'=>'/summary','start'=>$start,'end'=>$start+mb_strlen($name),'fact_id'=>$whole->id])],'/summary');
fullCheck('entire-name-one-bound-atom',count($spans)===1&&$spans[0][0]===$start&&$spans[0][1]===$start+mb_strlen($name));
fullCheck('annotation-order-independent',findName(project($legacy,array_reverse($a)),$name)!==null);
fullCheck('unreviewed-text-not-automatically-authorized',names(project($legacy,[]))===[]);
fullCheck('explicit-full-annotation-supported',findName(project($legacy,annotations('/sources/0/title',$legacy['evidence']['sources'][0]['title'],[[$name,'product']])),$name)!==null);
$l=legacy('Quillstack Labs VectorGate','ordinary text');
$disjoint=project($l,annotations('/sources/0/title',$l['evidence']['sources'][0]['title'],[['Quillstack Labs','company'],['VectorGate','product']]));
fullCheck('disjoint-names-never-concatenated',count(names($disjoint))===2&&findName($disjoint,'Quillstack Labs VectorGate')===null);
$l=legacy('Quillstack Labs','Labs VectorGate');
$different=project($l,array_merge(annotations('/sources/0/title','Quillstack Labs',[['Quillstack Labs','company']]),annotations('/sources/0/fragments/0/text','Labs VectorGate',[['Labs VectorGate','product']])));
fullCheck('different-source-fields-never-concatenated',count(names($different))===2&&findName($different,'Quillstack Labs VectorGate')===null);
$l=legacy('Quillstack Labs VectorGate','ordinary text');
$p=project($l,annotations('/sources/0/title',$l['evidence']['sources'][0]['title'],[['Quillstack Labs','person'],['Labs VectorGate','product']]));
fullCheck('person-product-overlap-not-merged',count(names($p))===2);
$p=project($l,annotations('/sources/0/title',$l['evidence']['sources'][0]['title'],[['Quillstack Labs','company'],['Labs VectorGate','company']]));
fullCheck('company-union-keeps-company-type',findName($p,'Quillstack Labs VectorGate')->name_type==='company');
$l=legacy('Quillstack Labs VectorGate Platform','ordinary text');
$p=project($l,annotations('/sources/0/title',$l['evidence']['sources'][0]['title'],[['Quillstack Labs','company'],['Labs VectorGate','product'],['VectorGate Platform','product']]));
fullCheck('transitive-overlaps-complete-full-name',findName($p,'Quillstack Labs VectorGate Platform')!==null&&count(names($p))===4);
$l=legacy('Quillstack Labs','ordinary text');$l['evidence']['sources'][]=array_replace($l['evidence']['sources'][0],['id'=>'S2','title'=>'Labs VectorGate']);
$p=project($l,array_merge(annotations('/sources/0/title','Quillstack Labs',[['Quillstack Labs','company']]),annotations('/sources/1/title','Labs VectorGate',[['Labs VectorGate','product']],'S2')));
fullCheck('different-sources-never-concatenated',count(names($p))===2);
$bad=$a;$bad[0]['end']=999999;$code=null;try{project($legacy,$bad);}catch(CDCA_C2_Error $e){$code=$e->getMessage();}fullCheck('out-of-range-reviewed-span-rejected',$code==='INVALID_SCHEMA');
$bad=$a;$bad[0]['source_id']='S2';$code=null;try{project($legacy,$bad);}catch(CDCA_C2_Error $e){$code=$e->getMessage();}fullCheck('source-id-mismatch-rejected',$code==='INPUT_CHANGED');
// Whole server result validation independently repeats facts, hashes, provenance and source references.
$input=unserialize(serialize($cycle->claim_response->job->input));$s=$input->evidence_snapshot;
$s->sources[0]->fragments[0]->text.=' '.$name.'.';$s->sources[0]->content_sha256=hash('sha256',$s->sources[0]->fragments[0]->text);
$start=mb_strpos($s->sources[0]->fragments[0]->text,$name);$s->fact_ledger[]=CDCA_C2_JSON::object(['id'=>'F999','kind'=>'name','canonical'=>CDCA_C2_Facts::canonical('name',$name),'aliases'=>[$name],'name_type'=>'product','locations'=>[['source_id'=>'S1','pointer'=>'/sources/0/fragments/0/text','start'=>$start,'end'=>$start+mb_strlen($name)]]]);
$builder->validate($s,true);$input->evidence_sha256=CDCA_C2_JSON::hash($s);$hash=CDCA_C2_JSON::hash($input);$r=unserialize(serialize($cycle->complete->result));$r->input_sha256=$hash;$r->evidence_sha256=$input->evidence_sha256;$r->document->summary=$name.' requires review.';
$r->document->fact_bindings=array_values(array_filter($r->document->fact_bindings,static fn($b)=>$b->field!=='/summary'));$r->document->fact_bindings[]=CDCA_C2_JSON::object(['field'=>'/summary','start'=>0,'end'=>mb_strlen($name),'fact_id'=>'F999']);
$now=strtotime($r->provenance->completed_at);$checked=CDCA_C2_Result::validate($r,$input,$hash,$schema,$facts,$now);
fullCheck('server-complete-validation-long-name',true);
$r->document->fact_bindings=array_values(array_filter($r->document->fact_bindings,static fn($b)=>$b->field!=='/summary'));$code=null;
try{CDCA_C2_Result::validate($r,$input,$hash,$schema,$facts,$now);}catch(CDCA_C2_Error $e){$code=$e->getMessage();}
fullCheck('worker-pass-does-not-bypass-server-binding',$code==='UNBOUND_FACT');
$old=unserialize(serialize($input->evidence_snapshot));$old->facts_policy='c2-facts/3';$copy=serialize($old);$code=null;
try{$builder->validate($old,true);}catch(CDCA_C2_Error $e){$code=$e->getMessage();}
fullCheck('old-policy-snapshot-fails-closed-without-mutation',$code==='INVALID_SCHEMA'&&serialize($old)===$copy);
echo json_encode(['pass'=>count(array_filter($checks)),'total'=>count($checks),'checks'=>$checks],JSON_PRETTY_PRINT),"\n";
