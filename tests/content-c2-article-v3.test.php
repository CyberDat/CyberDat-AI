<?php
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');
$p=__DIR__.'/../wp-content/plugins/cyberdat-content';
foreach(['error','json','unicode','schema','facts','snapshot','article-context','article-policy'] as $m){require_once $p.'/includes/c2/'.$m.'.php';}
$schema=CDCA_C2_Schema::article();$facts=new CDCA_C2_Facts($schema->caps());
$data=json_decode(stream_get_contents(STDIN),false,128,JSON_THROW_ON_ERROR);$results=[];
foreach($data as $v){$actual='PASS';$code=null;
 try{
  if($v->kind==='schema'){$schema->validate($v->schema,$v->instance);}
  elseif($v->kind==='role'){CDCA_C2_Error::need(CDCA_C2_Article::roleAllowed($v->role,$v->field,$v->claim,$v->context_field??null,$v->fact_kind??null),$v->role==='cyberdat_context'?'CONTEXT_SCOPE_DENIED':'ATTRIBUTION_ROLE');}
  else{CDCA_C2_Article::validate($v->document,$v->snapshot,$facts);}
 }catch(CDCA_C2_Error $e){$actual='REJECT';$code=$e->getMessage();}catch(Throwable $e){$actual='INTERNAL_ERROR';$code=get_class($e).': '.$e->getMessage();}
 $results[]=['id'=>$v->id,'actual'=>$actual,'code'=>$code];
}
echo json_encode($results,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE),"\n";
