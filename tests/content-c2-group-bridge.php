<?php
declare(strict_types=1);define('ABSPATH','/isolated-group-profile/');define('CDCA_C2_ISOLATED_TEST',true);
$p=__DIR__.'/../wp-content/plugins/cyberdat-content';require $p.'/includes/contracts.php';require $p.'/includes/evidence.php';
foreach(['error','json','unicode','schema','facts','config','snapshot','enrichment','article-context','context31','article31','input31','image','story','editorial-data','story-input','result'] as $m){require_once $p.'/includes/c2/'.$m.'.php';}
$schema=CDCA_C2_Schema::group();$facts=new CDCA_C2_Facts($schema->caps());
while(($line=fgets(STDIN))!==false){$v=json_decode($line,false,512,JSON_THROW_ON_ERROR);try{
 if($v->kind==='provenance'){(new ReflectionMethod(CDCA_C2_Result::class,'storyProvenance'))->invoke(null,$v->provenance,$v->generation,strtotime($v->provenance->completed_at)+1,$v->cover);echo "PASS\n";continue;}
 if($v->kind==='lines'){echo json_encode(CDCA_C2_Story_Rules::codeLines($v->snapshot),JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR),"\n";continue;}
 if($v->kind==='rule'){$a=$v->args;$attrs=[(object)['claim'=>$a->claim??'','source_id'=>'S1','fragment_ids'=>['E1'],'marker'=>1]];$sources=['S1'=>(object)['id'=>'S1','role'=>$a->role??'','fragments'=>[(object)['id'=>'E1','text'=>$a->source??'','locator'=>'x']]]];
  $r=CDCA_C2_Story_Rules::run((object)['derivation_policy'=>'c2-story-derivation/7'],static fn()=>match($v->fn){'mismatch'=>CDCA_C2_Story_Rules::statementMismatch($a->text,$a->vendor,(array)$a->actors),'distorted'=>CDCA_C2_Story_Rules::directiveDistorted($a->text,$attrs,$sources),'mask'=>CDCA_C2_Story_Rules::maskDirectives($a->text,$attrs,$sources),'fixStatement'=>CDCA_C2_Story_Rules::fixStatement($a->text),'withdrawn'=>CDCA_C2_Story_Rules::fixWithdrawn([$a->text]),'inside'=>CDCA_C2_Story_Rules::fixInside($a->vulnerable,$a->fixed),'rows'=>CDCA_C2_Story_Rules::rowsContradict($a->rows,$a->texts)});echo json_encode($r,JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR),"\n";continue;}
 if($v->kind==='compile'){$s=$v->input->evidence_snapshot;$s->story_support=CDCA_C2_Story_Input::support($s,$s->story_support->approved_terms);$s->admission=clone $s->story_support->admission;$v->input->brief->admission=clone $s->admission;$v->input->evidence_sha256=CDCA_C2_JSON::hash($s);echo CDCA_C2_JSON::canonical($v->input),"\n";continue;}
 $schema->validate('snapshot.schema.json',$v->input->evidence_snapshot);$schema->validate('brief.schema.json',$v->input->brief);CDCA_C2_Group::metadata($v->input);
 if(isset($v->result)){CDCA_C2_Group::document($v->result,$v->input);CDCA_C2_Story::validate($v->result,$v->input,$facts);}echo "PASS\n";
}catch(Throwable $e){echo $e instanceof CDCA_C2_Error?$e->getMessage():'INTERNAL_ERROR',"\n";}}
