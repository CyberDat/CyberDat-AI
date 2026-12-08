<?php
/** Reviewed synthetic scope plan, attached to real offline extractor output; no generated article. */
function c2ArticleBriefPlan(array $legacy,array $job,CDCA_C2_Config $config,CDCA_C2_Facts $facts,string $uuid,int $now,string $key): array {
 $base=CDCA_C2_Input::build($job,$legacy,$config,new CDCA_C2_Schema(),$facts,$uuid,$now,$legacy['c2_scope']['annotations']);$s=$base->evidence_snapshot;CDCA_C2_Context::append($s,$key,$facts);$context=end($s->sources);$check=null;
 foreach($context->fragments as $f){if(in_array($context->context_provenance->field_map->{$f->id},['check_version','check_exposure'],true)){$check=$f;break;}}
 return ['policy'=>'c2-article-support/1','context_key'=>$key,'allowed_formats'=>['news_brief'],'paragraph_support'=>[['source_id'=>$s->sources[0]->id,'fragment_ids'=>[$s->sources[0]->fragments[2]->id]]],'attack_step_support'=>[],'affected_rows'=>[],'how_to_check_support'=>[['id'=>'HC1','text'=>'Read the supplied interface.','source_id'=>$context->id,'fragment_ids'=>[$check->id]]],'action_support'=>[],'cloud_action_state'=>$key==='azure-api-management'?'not_stated_in_frozen_vendor_sources':'not_cloud','allowed_cover_hints'=>['web'],'omissions'=>[['id'=>'U1','topic'=>'affected deployment count','sources_reviewed'=>[$s->sources[0]->id]]]];
}
/** Deterministic test draft from the actual frozen source set, no model/network invocation. */
function c2ArticleBriefDocument(stdClass $input,CDCA_C2_Facts $facts): stdClass {
 $snap=$input->evidence_snapshot;$ctx=null;foreach($snap->sources as $s){if($s->role==='cyberdat_context'){$ctx=$s;}}
 [$record]=CDCA_C2_Context::record($snap->article_support->context_key);$product=$record['display_name'];$about=$ctx->fragments[0];$checkUnit=$snap->article_support->how_to_check_support[0];$check=null;foreach($ctx->fragments as $f){if(in_array($f->id,$checkUnit->fragment_ids,true)){$check=$f;}}
 $sources=[];$numbers=[];$sourceMap=[];foreach($snap->sources as $i=>$s){$numbers[$s->id]=$i+1;$sourceMap[$s->id]=$s;$sources[]=['number'=>$i+1,'source_id'=>$s->id,'fragment_ids'=>array_map(fn($f)=>$f->id,$s->fragments)];}
 $cloud=$snap->article_support->context_key==='azure-api-management';$cwes=[];foreach($snap->fact_ledger as $f){if($f->kind==='cwe'){$cwes[]=$f->canonical;}}
 $aboutText=$snap->article_support->context_key==='xen-orchestra'?'Xen Orchestra is a web-based management console for XCP-ng hosts, developed by Vates.':str_replace('"','',$about->text);$checkText=$snap->article_support->context_key==='xen-orchestra'?'The About page shows the xo-server version, plus the xo-web version.':str_replace('"','',$check->text);
 $doc=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-document/3','format'=>'news_brief','headline_hook'=>$product.' faces an access risk','dek'=>'The supplied catalog confirms exploitation [1].','tldr'=>['The issue is listed in the supplied catalog [1].',$product.' is described in the approved context ['.$numbers[$ctx->id].'].','Review the supplied sources [1].'],'key_facts'=>['cve'=>$snap->scope->target->cve,'status'=>'known_exploited','product'=>$product,'impact'=>null,'fixed_in'=>null,'cwe'=>array_values(array_unique($cwes))],'what_happened'=>['The supplied catalog confirms exploitation [1].'],'how_to_check'=>[['support_id'=>$checkUnit->id,'text'=>$checkText]],'what_to_do'=>$cloud?[['kind'=>'cloud_action_unknown','support_id'=>null,'text'=>CDCA_C2_Article::CLOUD_TEXT]]:[],'unknowns'=>['The sources do not say how many deployments are affected [1].'],'about_product'=>$aboutText,'sources'=>$sources,'cover'=>['hook'=>$product,'scene_lines'=>[$product],'template_hint'=>'web'],'fact_bindings'=>[],'attributions'=>[]]);
 $add=static function(string $field,string $claim,string $sid,array $fragments,?string $support=null)use($doc,$numbers): void {$a=CDCA_C2_JSON::object(['field'=>$field,'claim'=>$claim,'source_id'=>$sid,'fragment_ids'=>$fragments,'marker'=>$numbers[$sid],'support_id'=>$support]);foreach($doc->attributions as $old){if(CDCA_C2_JSON::hash($a)===CDCA_C2_JSON::hash($old)){return;}}$doc->attributions[]=$a;};
 $kev=$snap->sources[0];$kevFragments=array_map(fn($f)=>$f->id,$kev->fragments);
 foreach(CDCA_C2_Article::leaves($doc) as $field=>$text){
  if(str_starts_with($field,'/key_facts/cve')||str_starts_with($field,'/key_facts/cwe')){/* Binding below chooses the actual official location. */}
  elseif(str_starts_with($field,'/how_to_check/')){$add($field,'how_to_check',$ctx->id,[$check->id],$checkUnit->id);}
  elseif(str_starts_with($field,'/unknowns/')){$add($field,'source_limit',$kev->id,$kevFragments,'U1');}
  elseif(str_starts_with($field,'/what_to_do/')){$add($field,'product_context',$ctx->id,[$about->id]);}
  elseif($field==='/about_product'||str_starts_with($field,'/cover/')||$field==='/key_facts/product'||$field==='/tldr/1'){$add($field,'product_context',$ctx->id,[$about->id]);}
  elseif($field==='/what_happened/0'){$u=$snap->article_support->paragraph_support[0];$add($field,'exploitation',$u->source_id,$u->fragment_ids);}
  else{$add($field,'exploitation',$kev->id,$kevFragments);}
  $masked=preg_replace_callback('/\[[1-9][0-9]?\]/',fn($m)=>str_repeat(' ',strlen($m[0])),$text);
  try{$scanned=$facts->scan($masked,$snap->fact_ledger);}catch(CDCA_C2_Error $error){throw new RuntimeException('Native fixture field '.$field.' / '.$snap->article_support->context_key.' / '.$error->getMessage(),0,$error);}
  foreach($scanned as [$a,$b,$kind,$ids]){$found=null;
   foreach($snap->fact_ledger as $fact){if(!in_array($fact->id,$ids,true)){continue;}foreach($fact->locations as $li=>$loc){$s=$sourceMap[$loc->source_id];$parts=explode('/',$loc->pointer);$fragment=$s->fragments[(int)$parts[4]];$claim=$kind==='cve'?'cve_identity':($kind==='cwe'?'cwe_identity':($s->role==='cyberdat_context'?(str_starts_with($field,'/how_to_check/')?'how_to_check':'product_context'):'cve_identity'));$cf=$s->role==='cyberdat_context'?$s->context_provenance->field_map->{$fragment->id}:null;
    if($s->role==='cyberdat_context'&&$field==='/what_to_do/0/text'&&$kind==='name'&&$fact->canonical==='microsoft'){$allowed=true;}else{$allowed=CDCA_C2_Article::roleAllowed($s->role,$field,$claim,$cf,$kind);}
    if(!$allowed){continue;}if(str_starts_with($field,'/how_to_check/')&&!in_array($fragment->id,$checkUnit->fragment_ids,true)){continue;}$found=[$fact,$li,$loc,$fragment,$claim];break 2;
   }}if($found===null){throw new RuntimeException('No safe fixture fact location for '.$field);}
   [$fact,$li,$loc,$fragment,$claim]=$found;$add($field,$claim,$loc->source_id,[$fragment->id],str_starts_with($field,'/how_to_check/')?$checkUnit->id:null);$doc->fact_bindings[]=CDCA_C2_JSON::object(['field'=>$field,'start'=>$a,'end'=>$b,'fact_id'=>$fact->id,'location_index'=>$li]);
  }
 }
 $add('/key_facts/status','exploitation',$kev->id,$kevFragments);return $doc;
}
