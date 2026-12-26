<?php
/** Bounded dead-letter metadata, not an ingestion/retry queue. Existing page-map wire shape is preserved. */
defined('ABSPATH') || exit;
function cdra_crossref_meta_key($key){return str_replace('discovery_withheld:crossref:','withheld_meta:crossref:',$key);}
function cdra_crossref_indexed($entry){
 $t=$entry['metadata']['indexed']['date-time']??null;if(!is_string($t)){return null;}try{return cdra_time($t);}catch(CDRA_Error $e){return null;}
}
function cdra_crossref_defer($s,$diagnostics,$window){
 if(!$diagnostics){return null;}$key='discovery_withheld:crossref:'.substr(hash('sha256',$window['start'].':'.$window['end'].':'.$window['offset']),0,24);$page=$s->get($key,[]);foreach($diagnostics as $d){$page[$d['key']]=$d;}cdra_need(count($page)<=25&&strlen(cdra_json($page))<=2097152,'crossref_withheld_capacity');
 $meta=$s->get(cdra_crossref_meta_key($key),[]);$s->put($key,$page);$s->put(cdra_crossref_meta_key($key),['schema'=>1,'legacy'=>false,'start'=>(int)$window['start'],'end'=>(int)$window['end'],'offset'=>(int)$window['offset'],'first_seen'=>$meta['first_seen']??time(),'last_seen'=>time()]);return $key;
}
function cdra_crossref_cleanup($s,$now=null){
 $now=$now??time();$checkpoint=$s->get('discovery_checkpoint:crossref');$active=$s->get('discovery_window:crossref');$like=$s->db->esc_like('discovery_withheld:crossref:').'%';$keys=$s->db->get_col($s->db->prepare("SELECT state_key FROM {$s->prefix}state WHERE state_key LIKE %s ORDER BY state_key LIMIT 2001",$like));cdra_need(!$s->db->last_error&&count($keys)<=2000,'crossref_deferred_pages_capacity');$changes=[];$removed=0;$legacy=0;
 foreach($keys as $key){$page=$s->get($key,[]);cdra_need(is_array($page)&&count($page)<=20000&&strlen(cdra_json($page))<=2097152,'crossref_withheld_schema');$mk=cdra_crossref_meta_key($key);$meta=$s->get($mk);
  if(!$meta){$meta=['schema'=>1,'legacy'=>true,'first_seen'=>$now,'last_seen'=>$now];$s->put($mk,$meta);$legacy++;}
  cdra_need(is_array($meta)&&($meta['schema']??0)===1&&is_int($meta['last_seen']??null),'crossref_withheld_provenance');$keep=$page;
  foreach($page as $id=>$entry){
   if($removed>=250){break;}cdra_need(is_array($entry)&&isset($entry['metadata'],$entry['reason']),'crossref_withheld_schema');$indexed=cdra_crossref_indexed($entry);
   if(!empty($meta['legacy'])){
    // A hashed legacy page name cannot prove its range. Only a validated indexed timestamp behind
    // the completed frontier and outside the overlap can establish that this entry is not pending.
    $closed=is_int($checkpoint)&&$indexed!==null&&$indexed<$checkpoint-3600;
    if(is_array($active)&&($indexed===null||$indexed>=$active['start']&&$indexed<=$active['end'])){$closed=false;}
   }else{
    $closed=is_int($meta['end']??null)&&is_int($meta['start']??null)&&is_int($checkpoint)&&$meta['end']<=$checkpoint;
    if(is_array($active)&&$meta['start']===$active['start']&&$meta['end']===$active['end']){$closed=false;}
   }
   if(!$closed){continue;}$processed=false;$doi=$entry['metadata']['DOI']??null;$deposited=$entry['metadata']['deposited']['date-time']??null;
   if(is_string($doi)&&is_string($deposited)){
    try{$doi=cdra_discovery_doi($doi);$version=cdra_time($deposited);$stored=$s->db->get_var($s->db->prepare("SELECT source_updated FROM {$s->prefix}items WHERE source='crossref' AND source_key=%s",hash('sha256',$doi)));cdra_need(!$s->db->last_error,'database_read');$processed=is_string($stored)&&strtotime($stored.' UTC')>=$version;}catch(CDRA_Error $e){if(!in_array($e->getMessage(),['paper_doi','invalid_timestamp'],true)){throw $e;}}
   }
   $expired=$now-$meta['last_seen']>=7*86400&&in_array($entry['reason'],['crossref_publication_incomplete','paper_doi','discovery_date','discovery_title'],true);
   if($processed||$expired){unset($keep[$id]);$removed++;}
  }
  if($keep!==$page){$changes[$key]=['page'=>$keep,'meta_key'=>$mk];}
 }
 $proof=null;
 if($changes){$names=[];foreach($changes as $key=>$x){$names[]=$key;$names[]=$x['meta_key'];}$placeholders=implode(',',array_fill(0,count($names),'%s'));$where=$s->db->prepare("state_key IN ($placeholders)",...$names);$proof=cdra_other_recovery($s,[['table'=>'state','where'=>$where,'order'=>'state_key']]);
  foreach($changes as $key=>$x){if($x['page']){$s->put($key,$x['page']);}else{$s->query($s->db->prepare("DELETE FROM {$s->prefix}state WHERE state_key IN (%s,%s)",$key,$x['meta_key']));}}
 }
 $n=$s->db->get_row($s->db->prepare("SELECT COUNT(*) pages,COALESCE(SUM(JSON_LENGTH(payload)),0) entries,COALESCE(SUM(OCTET_LENGTH(payload)),0) bytes FROM {$s->prefix}state WHERE state_key LIKE %s",$like),ARRAY_A);cdra_need(!$s->db->last_error&&(int)$n['pages']<=2000&&(int)$n['entries']<=20000&&(int)$n['bytes']<=32*1048576,'crossref_deferred_protected_capacity');
 $health=$s->get('health:crossref',[]);$pointer=$health['discovery_stats']['withheld_metadata_key']??null;if(is_string($pointer)&&isset($changes[$pointer])&&!$changes[$pointer]['page']){unset($health['discovery_stats']['withheld_metadata_key']);$s->put('health:crossref',$health);}
 $s->put('crossref_deferred_retention',['schema'=>1,'at'=>$now,'pages'=>(int)$n['pages'],'entries'=>(int)$n['entries'],'bytes'=>(int)$n['bytes'],'limits'=>['pages'=>2000,'entries'=>20000,'bytes'=>32*1048576],'forensic_days'=>7,'last_removed'=>$removed,'legacy_provenance_added'=>$legacy,'backup'=>$proof]);return $removed;
}
