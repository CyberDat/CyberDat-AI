<?php
declare(strict_types=1);
define('ABSPATH','/isolated/');
$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/';foreach(['error','json','unicode','schema','facts','snapshot','article-context','context31','article31','input31','image'] as $m){require_once $p.$m.'.php';}
$schema=CDCA_C2_Schema::article31();$facts=new CDCA_C2_Facts($schema->caps());$vectors=json_decode(stream_get_contents(STDIN));$out=[];
foreach($vectors as $v){$actual='PASS';$code=null;try{
 if($v->kind==='schema'){$schema->validate($v->schema,$v->instance);}
 elseif($v->kind==='role'){$x=$v->instance;CDCA_C2_Error::need(CDCA_C2_Article31::roleAllowed($x->role,$x->field??'',$x->claim),'ATTRIBUTION_ROLE');}
 elseif($v->kind==='context'){CDCA_C2_Context31::validate($v->instance);}
 elseif($v->kind==='image'){$instance=$v->instance;$b=base64_decode($instance->base64,true);CDCA_C2_Image::sanitize($b,$instance->meta);}
 elseif($v->kind==='result'){$input=$v->instance->claim_response->job->input;CDCA_C2_Input31::validateBrief($input);CDCA_C2_Article31::validate($v->instance->complete->result->document,$input->evidence_snapshot,$facts);}
 else{CDCA_C2_Article31::validate($v->document,$v->snapshot,$facts);}
 }catch(CDCA_C2_Error $e){$actual='REJECT';$code=$e->getMessage();}catch(Throwable $e){$actual='INTERNAL_ERROR';$code=get_class($e).': '.$e->getMessage();}$out[]=['id'=>$v->id,'actual'=>$actual,'code'=>$code];}
echo json_encode($out,JSON_UNESCAPED_SLASHES),"\n";
