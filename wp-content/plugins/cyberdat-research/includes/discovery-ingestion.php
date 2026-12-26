<?php
defined('ABSPATH') || exit;
function cdra_discovery_query($source,$q){
 $spec=cdra_spec($source);if($spec['format']==='rss'){cdra_need(!$q,'query_rejected');return '';}
 if($spec['format']==='arxiv'){
  cdra_need(array_keys($q)===['search_query','start','max_results','sortBy','sortOrder']&&$q['search_query']==='cat:cs.CR'&&is_int($q['start'])&&$q['start']>=0&&$q['start']<=500&&$q['max_results']===25&&$q['sortBy']==='lastUpdatedDate'&&$q['sortOrder']==='descending','academic_query');
 }elseif($spec['format']==='crossref'){
  cdra_need(array_keys($q)===['query','filter','rows','cursor','sort','order']&&$q['query']==='cybersecurity'&&preg_match('/^from-index-date:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2},until-index-date:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/D',$q['filter'])&&$q['rows']===25&&is_string($q['cursor'])&&strlen($q['cursor'])<=4096&&!preg_match('/[\x00-\x20]/',$q['cursor'])&&$q['sort']==='indexed'&&$q['order']==='asc','academic_query');
 }else{throw new CDRA_Error('academic_query');}
 return '?'.http_build_query($q,'','&',PHP_QUERY_RFC3986);
}
function cdra_discovery_ingest($service,$source){
 $s=$service->store;$spec=cdra_spec($source);cdra_need(cdra_discovery_enabled($source,$s),'source_disabled');$health=$s->get('health:'.$source,[]);$q=[];$window=null;
 if($spec['format']!=='rss'){
  $window=$s->get('discovery_window:'.$source);if(!$window){$safe_end=time()-600;$checkpoint=$s->get('discovery_checkpoint:'.$source,$safe_end-86400);$end=$source==='crossref'?min($safe_end,$checkpoint+21600):$safe_end;$window=['start'=>$checkpoint-3600,'end'=>$end,'offset'=>0,'cursor'=>'*','seen'=>[]];$s->put('discovery_window:'.$source,$window);}
  if($spec['format']==='arxiv'){$q=['search_query'=>'cat:cs.CR','start'=>$window['offset'],'max_results'=>25,'sortBy'=>'lastUpdatedDate','sortOrder'=>'descending'];}
  else{$q=['query'=>'cybersecurity','filter'=>'from-index-date:'.gmdate('Y-m-d\TH:i:s',$window['start']).',until-index-date:'.gmdate('Y-m-d\TH:i:s',$window['end']),'rows'=>25,'cursor'=>$window['cursor'],'sort'=>'indexed','order'=>'asc'];}
 }
 $conditional=$s->count($source)&&!$window?$health:[];
 // Re-read a deferred scheduled entry even if the feed ETag does not change at publication.
 if($source==='therecord'&&$s->get('discovery_deferred:therecord',[])){$conditional=[];}
 $response=$service->request($source,$q,$conditional);
 if($response['status']===304){cdra_need($s->count($source)>0,'feed_304_without_cache');$service->success($source,$response,false);return;}
 $diagnostics=[];$rows=cdra_discovery_parse($source,$response['body'],$diagnostics);$stats=['discovered'=>count($rows),'inserted'=>0,'duplicates'=>0,'updated'=>0];$done=count($rows)<25;$next=null;$api_count=count($rows);
 if($spec['format']==='crossref'){$raw=json_decode($response['body'],true,64,JSON_THROW_ON_ERROR);$api_count=count($raw['message']['items']);$done=$api_count<25;$stats['withheld_metadata']=count($diagnostics);$stats['skipped_missing_publication']=count(array_filter($diagnostics,static fn($d)=>$d['reason']==='crossref_publication_incomplete'));$next=$raw['message']['next-cursor']??null;cdra_need($done||is_string($next)&&$next!==$window['cursor'],'academic_cursor');}
 if($spec['format']==='arxiv'){
  foreach($rows as $row){if(cdra_time($row['source_updated'])<$window['start']){$done=true;}}
  cdra_need($window['offset']<=500,'academic_window_capacity');
 }
 $ds=new CDRA_Discovery_Store($s);
 $s->other_transaction($source,function()use($service,$s,$ds,$source,$rows,$response,$window,$done,$next,$spec,$api_count,$diagnostics,&$stats){
  if($source==='crossref'&&$diagnostics){$stats['withheld_metadata_key']=cdra_crossref_defer($s,$diagnostics,$window);}
  foreach($rows as $record){
   if($window&&$spec['format']==='arxiv'&&cdra_time($record['source_updated'])<$window['start']){continue;}
   if($window&&isset($window['seen'][$record['source_id']])){throw new CDRA_Error('academic_pagination_shift');}
   $result=$ds->persist($record);$stats[$result['inserted']?'inserted':($result['duplicate']?'duplicates':'updated')]++;
   if($window){$window['seen'][$record['source_id']]=true;}
   $stats['last_record']=$record['canonical_url'];
  }
  if($source==='therecord'){$deferred=array_column($diagnostics,'publication');cdra_need(count($deferred)<=25,'discovery_deferred_capacity');$s->put('discovery_deferred:therecord',$deferred);}
  $service->success($source,$response);
  if($window){
   if($done){$s->put('discovery_checkpoint:'.$source,$window['end']);$s->put('discovery_window:'.$source,null);if($source==='crossref'){$h=$s->get('health:'.$source);$h['catchup_pending']=$window['end']<time()-600;if($h['catchup_pending']){$h['next_due']=time()+300;}$s->put('health:'.$source,$h);}}
   else{$window['offset']+=$api_count;$window['cursor']=$next??'*';cdra_need($window['offset']<=($source==='crossref'?10000:500)&&strlen(cdra_json($window))<=2097152,'academic_window_capacity');$s->put('discovery_window:'.$source,$window);$h=$s->get('health:'.$source);$h['next_due']=time()+300;$s->put('health:'.$source,$h);}
  }
  if($source==='crossref'){cdra_crossref_cleanup($s);if(isset($stats['withheld_metadata_key'])&&$s->get($stats['withheld_metadata_key'])===null){unset($stats['withheld_metadata_key']);}}
  $h=$s->get('health:'.$source);$h['discovery_stats']=$stats;$h['connection']=$s->count($source)>0?'ACTIVE':'EMPTY';$h['records_inserted_total']=($h['records_inserted_total']??0)+$stats['inserted'];$h['records_duplicates_total']=($h['records_duplicates_total']??0)+$stats['duplicates'];$h['records_discovered_total']=($h['records_discovered_total']??0)+$stats['discovered'];$s->put('health:'.$source,$h);
 });
}
