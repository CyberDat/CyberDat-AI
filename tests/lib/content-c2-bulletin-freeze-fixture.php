<?php
declare(strict_types=1);
/** Reviewed fixture-only scope/annotations; application gates stay unchanged. */
function c2BulletinFixtureReview(array $legacy,array $target): array {
 $units=[];$notes=[];$annotations=[];$nameCounts=[];$newSources=$legacy['evidence']['sources'];
 foreach($newSources as $i=>$source){$sid=$source['id'];$fragments=array_values(array_filter($legacy['evidence']['fragments'],static fn($f)=>$f['source_id']===$sid));
  foreach($fragments as $j=>$f){
   if($f['evidence_type']==='cve_metadata'){continue;}$text=$f['text'];$include=false;$lineMode=false;$reason='NON_TARGET_OR_REDUNDANT_CONTEXT';
   if($source['source']==='kev'){$include=in_array($f['locator'],['research.payload.cisa_original.vulnerabilityName','research.payload.cisa_original.shortDescription','research.payload.cisa_original.dateAdded','research.payload.cisa_original.dueDate','research.payload.cisa_original.dateAdded#template=cisa-kev-catalog-added/1'],true);}
   elseif($source['source']==='nvd'){$include=$target['cve']!=='CVE-2026-133469';}
   elseif($source['source']==='msrc'){$include=($source['source_id']??'')===$target['cve'];}
   elseif($source['source']==='cisa-advisories'){$lineMode=true;}
   elseif($source['source']==='vendor'){
    if($target['vendor']==='Drupal'){$include=in_array($j,[0,5,6,7,8],true);$reason='CREDITS_OR_NONESSENTIAL_METADATA';}
    elseif($target['vendor']==='Vates'){$include=in_array($j,[3,4,9],true);$lineMode=$j===0;$reason='DETECTION_INDICATORS_OR_OTHER_NONESSENTIAL_SECTION';}
   }
   if($lineMode){$offset=0;foreach(explode("\n",$text) as $line){if($line!==''){$match=CDCA_C2_Scope::cves($line)===[$target['cve']];$units[]=['source_id'=>$sid,'pointer'=>'/sources/'.$i.'/fragments/'.$j.'/text','start'=>$offset,'end'=>$offset+mb_strlen($line),'reviewed_cves'=>$match?[$target['cve']]:[],'reviewed_products'=>$match?[$target['product']]:[]];}$offset+=mb_strlen($line)+1;}$notes[]=['source'=>$sid,'locator'=>$f['locator'],'action'=>'select_only_exact_target_CVE_line'];continue;}
   if($text===''){continue;}$units[]=['source_id'=>$sid,'pointer'=>'/sources/'.$i.'/fragments/'.$j.'/text','start'=>0,'end'=>mb_strlen($text),'reviewed_cves'=>$include?[$target['cve']]:[],'reviewed_products'=>$include?[$target['product']]:[]];if(!$include){$notes[]=['source'=>$sid,'locator'=>$f['locator'],'reason'=>$reason];}
  }
 }
 $plan=['target'=>$target,'units'=>$units,'annotations'=>[]];$prepared=CDCA_C2_Scope::prepare($legacy,$plan);$audit=&$prepared['c2_scope']['audit'];$audit['operator_selection_notes']=$notes;$audit['received_cache']='Offline public HTML replay in an isolated database.';$prepared['c2_scope']['audit_sha256']=CDCA_C2_JSON::hash(CDCA_C2_JSON::object($audit));unset($audit);
 // Name annotations are literal reviewed company/product spans, only in selected fragments.
 $names=['company'=>['Microsoft','Vates','Drupal'],'product'=>['Microsoft Azure API Management','Microsoft Azure','Azure API Management','APIM Classic','APIM','Azure','Drupal Core','Drupal core','Drupal Steward','Xen Orchestra Appliance','Xen Orchestra','xo-server','XCP-ng','XenServer','XO','Known Exploited Vulnerabilities']];
 foreach($prepared['evidence']['sources'] as $i=>$source){$fs=array_values(array_filter($prepared['evidence']['fragments'],static fn($f)=>$f['source_id']===$source['id']));foreach($fs as $j=>$f){$text=$f['text'];$pointer='/sources/'.$i.'/fragments/'.$j.'/text';
  foreach($names as $type=>$aliases){foreach($aliases as $alias){preg_match_all('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($alias,'~').'(?![\p{L}\p{M}\p{N}_])~u',$text,$ms,PREG_OFFSET_CAPTURE);foreach($ms[0] as [$raw,$byte]){$nk=$type.':'.CDCA_C2_Facts::canonical('name',$raw);if(($nameCounts[$nk]??0)>=3){continue;}$nameCounts[$nk]=1+($nameCounts[$nk]??0);$start=mb_strlen(substr($text,0,$byte));$annotations[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$start,'end'=>$start+mb_strlen($raw),'kind'=>'name','name_type'=>$type];}}}
  preg_match_all('~(?<![\p{L}\p{M}\p{N}_])[0-9]+(?:\.[0-9]+)+(?![\p{L}\p{M}\p{N}_])~u',$text,$ms,PREG_OFFSET_CAPTURE);
  foreach($ms[0] as [$raw,$byte]){if(substr_count($raw,'.')!==1){continue;}$prefix=substr($text,max(0,$byte-70),min(70,$byte));$kind='version';if(preg_match('/"score"\s*:\s*$/D',$prefix)){$kind='number';}elseif(preg_match('/"version"\s*:\s*"$/D',$prefix)||str_ends_with($prefix,'CVSS:')||$source['source']==='vendor'){/* reviewed literal version or branch */}else{throw new RuntimeException('UNREVIEWED_DECIMAL_CONTEXT');}$start=mb_strlen(substr($text,0,$byte));$annotations[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$start,'end'=>$start+mb_strlen($raw),'kind'=>$kind];}
 }}
 $prepared['c2_scope']['annotations']=$annotations;return $prepared;
}
