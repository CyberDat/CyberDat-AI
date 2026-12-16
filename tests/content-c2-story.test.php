<?php
declare(strict_types=1);
define('ABSPATH','/isolated/');define('CDCA_C2_ISOLATED_TEST',true);
$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/';foreach(['error','json','unicode','schema','facts','snapshot','vendor','vendor-http','article-context','context31','article31','input31','image','story','editorial-data','story-input','result'] as $m){require_once $p.$m.'.php';}
$schema=CDCA_C2_Schema::story();$facts=new CDCA_C2_Facts($schema->caps());$vectors=json_decode(stream_get_contents(STDIN),false,128,JSON_THROW_ON_ERROR);$out=[];
foreach($vectors as $v){$actual='PASS';$field=null;try{$a=(array)($v->args??new stdClass());
 switch($v->kind){
  case 'full_wire':
  case 'wire':
   try {
    $request=CDCA_C2_JSON::decode($v->raw);
    $schema->validate($v->route.'.schema.json#/$defs/request',$request);
    $canonical=CDCA_C2_JSON::canonical($request);
    if(CDCA_C2_JSON::canonical(CDCA_C2_JSON::decode($canonical))!==$canonical){throw new RuntimeException('unstable wire hash');}
    $r=$request->result;
    $in=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.4/example.story.json'))->input;
    CDCA_C2_Result::validate($r,$in,CDCA_C2_JSON::hash($in),$schema,$facts,strtotime($r->provenance->completed_at));
   }catch(CDCA_C2_Error $e){$actual=$v->kind==='full_wire'?$e->getMessage():'REJECT';}
   break;
  case 'field_evidence':$actual=CDCA_C2_Story::fieldEvidence($a['text'],$a['attrs'],$a['markers'],(array)$a['sources']);break;
  case 'quote':$actual=CDCA_C2_Story::maskQuoteLeads($v->text,$v->text,$v->proof);break;
  case 'exploitation':$actual=CDCA_C2_Story::confirmedExploitation($v->args->sources)?'CONFIRMED':'UNCONFIRMED';break;
  case 'source_url':CDCA_C2_Story_HTTP::matchEntry($a['url'],$a['approved_entries']);break;
  case 'prose':$actual=CDCA_C2_Story::prose(...$a);break;
  case 'citation':$actual=CDCA_C2_Story::citation(...$a);break;
  case 'warning':$a['w']=(array)$a['w'];$actual=CDCA_C2_Story::warning(...$a);break;
  case 'admission':$actual=CDCA_C2_Story::admission(...$a)['decision'];break;
  case 'repair':$actual=$a['count']>=0&&$a['count']<=CDCA_C2_Story::data('story-policy')['repair_calls']?'PASS':'REPAIR_LIMIT';break;
  case 'scenario':$t=CDCA_C2_Story::scenario($a['attack_type'],$a['consequence_ids']);$actual=isset($a['text'])?CDCA_C2_Story::scenarioText($a['attack_type'],$a['consequence_ids'],$a['text'],$a['exploitation']??false):(count(CDCA_C2_Story::words($t))>=80&&count(CDCA_C2_Story::words($t))<=150?'PASS':'SCENARIO_LENGTH');break;
  case 'schema':try{$schema->validate($v->schema,$v->instance);}catch(CDCA_C2_Error $e){$actual='REJECT';}break;
  case 'support':$actual=CDCA_C2_Story_Input::support($v->input->evidence_snapshot);break;
  case 'scan':$actual=$facts->scan($v->text,$v->ledger);break;
  case 'document':CDCA_C2_Story::validate($v->result,$v->input,$facts);break;
  case 'result':$actual=CDCA_C2_Result::validate($v->result,$v->input,CDCA_C2_JSON::hash($v->input),$schema,$facts,strtotime($v->result->provenance->completed_at));break;
 }
 }catch(CDCA_C2_Error $e){$actual=$e->getMessage();$field=$e->field;}catch(Throwable $e){$actual='INTERNAL: '.get_class($e).': '.$e->getMessage();}$out[]=['id'=>$v->id,'actual'=>$actual,'field'=>$field];}
echo json_encode($out,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES),"\n";
