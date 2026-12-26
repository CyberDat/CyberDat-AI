<?php
/** Persisted, bounded NVD lanes. Caller owns the single ingestion advisory lock. */
defined('ABSPATH') || exit;
function cdra_nvd_dual_migrate($s,$now=null){
 $now=$now??time();if($s->get('nvd_dual')){return;}$cp=$s->get('nvd_checkpoint');cdra_need(is_int($cp)&&$cp>0,'nvd_migration_checkpoint');
 $old=$s->get('nvd_window');$target=$now-600;$origin=$now-7200;
 $prior=$s->get('health:nvd',[]);$lanes=[];foreach(['backlog','fresh_modified','fresh_published'] as $id){$lanes[$id]=['checkpoint'=>$id==='backlog'?$cp:null,'origin'=>$id==='backlog'?$cp:$origin,'next_due'=>$now,'failures'=>0,'error'=>'','window'=>null];}
 if(!empty($prior['last_error'])){$lanes['backlog']['next_due']=max($now,(int)($prior['next_due']??0));$lanes['backlog']['error']=$prior['last_error'];$lanes['backlog']['failures']=(int)($prior['failures']??0);}
 if($old){$end=cdra_time($old['end']);$covered=max($cp,min($end,(int)($old['time_proof']['covered_until']??$cp)));if($end>$cp){$lanes['backlog']['window']=['start'=>$cp,'end'=>$end,'covered_until'=>$covered,'pending'=>$covered<$end?[[$covered,$end]]:[],'working'=>null,'certificates'=>[],'certificate_chain'=>cdra_hash($old),'verified_rows'=>0,'adopted_prefix'=>[$cp,$covered]];}}
 $s->transaction(function()use($s,$cp,$old,$now,$target,$origin,$lanes){$s->put('nvd_dual_migration',['at'=>$now,'checkpoint'=>$cp,'window'=>$old,'health'=>$s->get('health:nvd'),'request_after'=>$s->get('nvd_request_after')]);$s->put('nvd_dual',['schema'=>2,'created_at'=>$now,'target'=>$target,'fresh_origin'=>$origin,'lanes'=>$lanes,'metrics'=>[],'recent'=>[]]);});
}
function cdra_nvd_dual_stage_key($lane,$n){return 'nvd_stage:'.$lane.':'.$n;}
function cdra_nvd_dual_fingerprints($rows){return array_map(static fn($r)=>[$r['source_id'],cdra_hash($r)],$rows);}
function cdra_nvd_dual_view($root){
 if(!is_array($root)){return null;}$out=['schema'=>2,'target'=>gmdate('c',$root['target']),'metrics'=>$root['metrics'],'kev_refresh'=>$root['kev_refresh']??null,'lanes'=>[]];
 foreach($root['lanes'] as $id=>$l){$w=$l['window'];$out['lanes'][$id]=['checkpoint'=>$l['checkpoint'],'origin'=>$l['origin'],'lag_seconds'=>$l['checkpoint']===null?null:max(0,time()-600-$l['checkpoint']),'last_http_success'=>$l['last_http_success']??null,'last_completed'=>$l['last_completed']??null,'remaining_to_fixed_target_seconds'=>$id==='backlog'?max(0,$root['target']-$l['checkpoint']):null,'next_due'=>$l['next_due'],'error'=>$l['error'],'failures'=>$l['failures'],'completed'=>$id==='backlog'&&$l['checkpoint']>=$root['target'],'window'=>$w?['start'=>$w['start'],'end'=>$w['end'],'covered_until'=>$w['covered_until'],'pending'=>count($w['pending']),'pass'=>$w['working']['pass']??null,'offset'=>$w['working']['offset']??0]:null];}return $out;
}
function cdra_nvd_dual_next($root,$now){$at=[];foreach($root['lanes'] as $id=>$l){if($id==='backlog'&&$l['checkpoint']>=$root['target']&&!$l['window']){continue;}$at[$id]=$l['next_due'];}if(isset($root['kev_refresh'])){$at['kev_refresh']=$root['kev_refresh']['next_due'];}return $at?min($at):$now+7200;}
function cdra_nvd_dual_window($root,$id,$now){
 $l=$root['lanes'][$id];if($l['window']){return $l['window'];}$cp=$l['checkpoint'];$start=$cp??$l['origin'];
 if($id==='backlog'){$end=min($root['target'],$start+86400);}else{$start=max($l['origin'],$start-7200);$end=min($now-600,($cp??$l['origin'])+79200);}
 if($end<=($cp??$l['origin'])){return null;}
 return ['start'=>$start,'end'=>$end,'covered_until'=>$start,'pending'=>[[$start,$end]],'working'=>null,'certificates'=>[],'certificate_chain'=>'','verified_rows'=>0];
}
function cdra_nvd_dual_finish($s,&$root,$id,&$l,&$w,$now){
 if($w['pending']){return;}
 cdra_need($w['covered_until']===$w['end'],'nvd_coverage_gap');$before=$l['checkpoint'];$l['checkpoint']=max((int)$before,$w['end']);$l['window']=null;
 $l['last_completed']=['start'=>$w['start'],'end'=>$w['end'],'at'=>$now,'rows'=>$w['verified_rows'],'certificate_chain'=>$w['certificate_chain'],'basis'=>'complete bounded response or identical two-pass ordered pagination; not a server snapshot'];
 if($id==='backlog'){$s->put('nvd_checkpoint',max((int)$s->get('nvd_checkpoint'),$l['checkpoint']));$s->put('nvd_window',null);$s->put('nvd_last_completed_window',['start'=>gmdate('Y-m-d\TH:i:s\Z',$w['start']),'end'=>gmdate('Y-m-d\TH:i:s\Z',$w['end']),'completed_at'=>$now,'status'=>'Complete','verified_results'=>$w['verified_rows'],'strategy'=>'verified_pagination_v2','completion_basis'=>$l['last_completed']['basis']]);}
 // A completed historical fresh-lane window must catch up before resuming the two-hour idle interval.
 $l['next_due']=$id==='backlog'||$w['end']<$now-7200?$now:$now+7200;
 $root['metrics']['checkpoint_seconds_by_lane'][$id]=($root['metrics']['checkpoint_seconds_by_lane'][$id]??0)+max(0,$l['checkpoint']-(int)($before??$l['origin']));
 $root['metrics']['checkpoint_seconds']=($root['metrics']['checkpoint_seconds']??0)+max(0,$l['checkpoint']-(int)($before??$l['origin']));
}
function cdra_nvd_dual_step($service,$id){
 $s=$service->store;$now=time();$root=$s->get('nvd_dual');$l=$root['lanes'][$id];$w=cdra_nvd_dual_window($root,$id,$now);
 if(!$w){$l['next_due']=$now+7200;$root['lanes'][$id]=$l;$s->put('nvd_dual',$root);return;}
 if(!$w['pending']){$s->transaction(function()use($s,&$root,$id,&$l,&$w,$now){cdra_nvd_dual_finish($s,$root,$id,$l,$w,$now);$root['lanes'][$id]=$l;$s->put('nvd_dual',$root);});return;}
 $range=$w['pending'][0];$work=$w['working']??['range'=>$range,'limit'=>$l['page_limit']??2000,'offset'=>0,'total'=>null,'pass'=>1,'parts'=>[],'identities'=>[],'restarts'=>0,'bytes'=>0];
 $q=['resultsPerPage'=>$work['limit'],'startIndex'=>$work['offset']];$prefix=$id==='fresh_published'?'pub':'lastMod';$q[$prefix.'StartDate']=gmdate('Y-m-d\TH:i:s\Z',$range[0]);$q[$prefix.'EndDate']=gmdate('Y-m-d\TH:i:s\Z',$range[1]);
 $requested_at=microtime(true);$before_requests=$service->requests;$event=['checkpoint_before'=>$l['checkpoint'],'recovering'=>!empty($l['error']),'lane'=>$id,'range'=>$range,'offset'=>$work['offset'],'limit'=>$work['limit'],'pass'=>$work['pass'],'at'=>$now];
 try{
  [$page,$response]=$service->page($q);$event['http']=$response['status'];$event['returned']=$page['count'];$event['total']=$page['total'];
  cdra_need($page['index']===$work['offset'],'nvd_page_offset');cdra_need($page['count']>0||$page['total']===0,'nvd_empty_partial');
  if($work['total']!==null){cdra_need($work['total']===$page['total'],'nvd_page_drift');}else{$work['total']=$page['total'];}
  cdra_need($page['total']<=5000,'nvd_range_capacity');
  $fingerprints=cdra_nvd_dual_fingerprints($page['rows']);$n=intdiv($work['offset'],$work['limit']);$key=cdra_nvd_dual_stage_key($id,$n);
  if($work['pass']===1){
   foreach($fingerprints as [$identity,$hash]){cdra_need(!isset($work['identities'][$identity]),'nvd_page_drift');$work['identities'][$identity]=true;}
   $encoded=cdra_json($page['rows']);$work['bytes']+=strlen($encoded);cdra_need(strlen($encoded)<=8388608&&$work['bytes']<=16777216,'nvd_memory_budget');
   $part=['offset'=>$work['offset'],'count'=>$page['count'],'sha256'=>hash('sha256',$encoded),'fingerprint'=>cdra_hash($fingerprints),'key'=>$key];$work['parts'][]=$part;
  }else{cdra_need(isset($work['parts'][$n])&&$work['parts'][$n]['offset']===$page['index']&&$work['parts'][$n]['count']===$page['count']&&hash_equals($work['parts'][$n]['fingerprint'],cdra_hash($fingerprints)),'nvd_page_drift');}
  $work['offset']+=$page['count'];cdra_need($work['offset']<=$page['total'],'nvd_page_count');
  $complete=$work['offset']===$page['total']&&($work['pass']===2||count($work['parts'])===1);
  if($work['pass']===1){cdra_need($work['offset']===$work['total']||$page['count']===$work['limit'],'nvd_short_page');}
  $s->transaction(function()use($s,$service,$id,&$root,&$l,&$w,&$work,$page,$response,$event,$key,$complete){
   if($work['pass']===1){$s->put($key,$page['rows']);}
   if($complete){
    cdra_need(count($work['identities'])===$work['total'],'nvd_range_count');$db_start=microtime(true);
    $parts=$work['parts'];$pages=(static function()use($s,$parts){foreach($parts as $part){try{$rows=$s->get($part['key']);}catch(JsonException $e){throw new CDRA_Error('nvd_staged_integrity');}cdra_need(is_array($rows)&&count($rows)===$part['count']&&hash_equals($part['sha256'],hash('sha256',cdra_json($rows))),'nvd_staged_integrity');yield $rows;}})();
    $s->nvd_certified_rows($pages);
    $root['metrics']['db_ms']=($root['metrics']['db_ms']??0)+(int)round((microtime(true)-$db_start)*1000);
    $w['verified_rows']+=$work['total'];$w['covered_until']=$work['range'][1];array_shift($w['pending']);$w['certificate_chain']=cdra_hash([$w['certificate_chain'],$work['range'],$work['total'],array_column($parts,'fingerprint')]);$w['certificates'][]=['range'=>$work['range'],'count'=>$work['total'],'passes'=>$work['pass'],'at'=>time()];$w['certificates']=array_slice($w['certificates'],-128);
    $s->clear_nvd_stage($id);$w['working']=null;
    $root['metrics']['certified_ranges']=($root['metrics']['certified_ranges']??0)+1;$root['metrics']['processed_cves']=($root['metrics']['processed_cves']??0)+$work['total'];
    $l['window']=$w;$l['next_due']=time();cdra_nvd_dual_finish($s,$root,$id,$l,$w,time());$service->success('nvd',$response);$s->put('nvd_last_incremental_success',time());
   }else{
    if($work['offset']===$work['total']){cdra_need(count($work['identities'])===$work['total'],'nvd_range_count');$work['pass']=2;$work['offset']=0;}
    $w['working']=$work;$l['window']=$w;$l['next_due']=time();
   }
   $l['error']='';$l['failures']=0;$l['last_http_success']=time();$root['lanes'][$id]=$l;$s->put('nvd_dual',$root);
  });
 }catch(Throwable $e){
  $e=$e instanceof CDRA_Error?$e:new CDRA_Error($e instanceof JsonException?'nvd_json':'processing_error');$code=$e->getMessage();
  // Re-read committed state after any rollback; a failed page never advances its cursor.
  $root=$s->get('nvd_dual');$l=$root['lanes'][$id];$w=$l['window']??$w;$existing=$w['working']??$work;
  $terminal_split=$range[1]-$range[0]<=1&&($code==='nvd_range_capacity'||$code==='nvd_range_count'||(in_array($code,['nvd_page_drift','nvd_partial_page','nvd_short_page','nvd_staged_integrity'],true)&&($existing['restarts']??0)>=2)||(in_array($code,['response_size','nvd_memory_budget'],true)&&($existing['limit']??2000)<=1));if($terminal_split){$code='nvd_indivisible_range';}
  if(in_array($code,['response_size','nvd_memory_budget','nvd_range_capacity','nvd_page_drift','nvd_partial_page','nvd_short_page','nvd_range_count','nvd_staged_integrity'],true)){
   $restarts=($existing['restarts']??0)+1;$limit=$existing['limit']??2000;
   $terminal_split=$range[1]-$range[0]<=1&&($code==='nvd_range_capacity'||$code==='nvd_range_count'||(in_array($code,['nvd_page_drift','nvd_partial_page','nvd_short_page','nvd_staged_integrity'],true)&&($existing['restarts']??0)>=2)||(in_array($code,['response_size','nvd_memory_budget'],true)&&($existing['limit']??2000)<=1));if($terminal_split){$code='nvd_indivisible_range';}
  if(in_array($code,['response_size','nvd_memory_budget'],true)&&$limit>1){$limit=max(1,intdiv($limit,2));$event['adaptive_limit']=$limit;}
   elseif(in_array($code,['nvd_page_drift','nvd_partial_page','nvd_short_page','nvd_staged_integrity'],true)&&$restarts<3){$event['restart']=$restarts;}
   else{cdra_need($range[1]-$range[0]>1,'nvd_indivisible_range');$w['pending']=array_merge(cdra_nvd_split_range($range),array_slice($w['pending'],1));$root['metrics']['splits']=($root['metrics']['splits']??0)+1;$restarts=0;$event['split']=true;}
   $l['page_limit']=$limit;$w['working']=['range'=>$w['pending'][0],'limit'=>$limit,'offset'=>0,'total'=>null,'pass'=>1,'parts'=>[],'identities'=>[],'restarts'=>$restarts,'bytes'=>0];$l['window']=$w;$l['next_due']=time();$root['lanes'][$id]=$l;$s->transaction(function()use($s,$id,$root){$s->clear_nvd_stage($id);$s->put('nvd_dual',$root);});
  }else{
   $l['window']=$w;$l['failures']=min(9,$l['failures']+1);$l['error']=$code;$l['next_due']=time()+max($e->retry,min(86400,300*2**($l['failures']-1)),in_array($code,['http_429','http_403'],true)?900:0);$l['last_failure']=['at'=>time(),'code'=>$code,'diagnostic'=>$e->diagnostic,'retry_at'=>$l['next_due']];if(in_array($code,['http_429','http_503'],true)){$s->put('nvd_request_after',max((int)$s->get('nvd_request_after',0),$l['next_due']));}$h=$s->get('health:nvd',[]);$h['last_http_status']=$e->diagnostic['http_status']??(preg_match('/^http_(\d{3})$/D',$code,$match)?(int)$match[1]:null);$h['last_transport']=$e->diagnostic?:['kind'=>$code,'http_status'=>$h['last_http_status']];$h['last_failure']=$l['last_failure'];$h['last_error_at']=time();$s->put('health:nvd',$h);$root['lanes'][$id]=$l;$root['metrics']['errors']=($root['metrics']['errors']??0)+1;$s->put('nvd_dual',$root);$s->log('nvd',$code);
  }$event['error']=$code;
 }
 $root=$s->get('nvd_dual');$event['requests']=$service->requests-$before_requests;$event['elapsed_ms']=(int)round((microtime(true)-$requested_at)*1000);$event['peak_memory_bytes']=memory_get_peak_usage(true);$event['checkpoint_after']=$root['lanes'][$id]['checkpoint'];if($event['recovering']&&empty($root['lanes'][$id]['error'])){$root['metrics']['recoveries']=($root['metrics']['recoveries']??0)+1;}$root['metrics']['api_requests']=($root['metrics']['api_requests']??0)+$event['requests'];$root['recent'][]=$event;$root['recent']=array_slice($root['recent'],-128);$s->put('nvd_dual',$root);
}
/** Preserve the existing bounded KEV-ID refresh as part of Fresh Sync, not historical coverage. */
function cdra_nvd_dual_kev($service){
 $s=$service->store;$root=$s->get('nvd_dual');$state=$root['kev_refresh'];$at=microtime(true);$before=$service->requests;$event=['lane'=>'fresh_kev','at'=>time()];
 try{
  $catalog=$s->get('kev_catalog');$ids=[];$known=[];$lookups=$s->get('nvd_kev_lookup',[]);
  if($catalog){foreach($s->db->get_results("SELECT source_id,last_seen FROM {$s->prefix}items WHERE source='nvd'",ARRAY_A) as $r){$known[$r['source_id']]=strtotime($r['last_seen'].' UTC');}cdra_need(!$s->db->last_error,'database_read');foreach($catalog['vulnerabilities'] as $r){$id=$r['cveID'];if((!isset($known[$id])||time()-$known[$id]>604800)&&($lookups[$id]??0)<=time()){$ids[]=$id;if(count($ids)===3){break;}}}}
  if($ids){[$page,$response]=$service->page(['cveIds'=>implode(',',$ids),'resultsPerPage'=>50,'startIndex'=>0]);cdra_need($page['index']===0&&$page['count']===$page['total']&&$page['count']<=count($ids),'nvd_kev_partial');foreach($page['rows'] as $r){cdra_need(in_array($r['source_id'],$ids,true),'nvd_id_mismatch');}
   $s->transaction(function()use($s,$service,$page,$response,$ids,$lookups,$catalog){$s->nvd_certified_rows([$page['rows']]);foreach($ids as $id){$lookups[$id]=time()+86400;}$allowed=array_fill_keys(array_column($catalog['vulnerabilities'],'cveID'),true);$s->put('nvd_kev_lookup',array_intersect_key($lookups,$allowed));$service->success('nvd',$response);});$event['returned']=$page['count'];$event['http']=200;
  }
  $state=['next_due'=>time()+7200,'error'=>'','failures'=>0,'last_checked'=>time()];
 }catch(Throwable $e){$e=$e instanceof CDRA_Error?$e:new CDRA_Error('processing_error');$state['failures']=min(9,($state['failures']??0)+1);$state['error']=$e->getMessage();$state['next_due']=time()+max($e->retry,min(86400,300*2**($state['failures']-1)),in_array($e->getMessage(),['http_429','http_403'],true)?900:0);if(in_array($e->getMessage(),['http_429','http_503'],true)){$s->put('nvd_request_after',max((int)$s->get('nvd_request_after',0),$state['next_due']));}$event['error']=$e->getMessage();}
 $root=$s->get('nvd_dual');$root['kev_refresh']=$state;$event['requests']=$service->requests-$before;$event['elapsed_ms']=(int)round((microtime(true)-$at)*1000);$root['metrics']['api_requests']=($root['metrics']['api_requests']??0)+$event['requests'];$root['recent'][]=$event;$root['recent']=array_slice($root['recent'],-128);$s->put('nvd_dual',$root);
}
function cdra_nvd_dual_run($service){
 $s=$service->store;cdra_need(($s->get('nvd_dual')['schema']??0)===2,'nvd_migration_required');$initial=$s->get('nvd_dual');if(!isset($initial['kev_refresh'])){$initial['kev_refresh']=['next_due'=>time(),'error'=>'','failures'=>0];$s->put('nvd_dual',$initial);}$done=[];
 for($i=0;$i<2;$i++){
  if(microtime(true)-$service->started>60||$service->requests>=2||(int)$s->get('nvd_request_after',0)>time()+35){break;}$root=$s->get('nvd_dual');$now=time();$due=[];
  foreach($root['lanes'] as $id=>$l){if($l['next_due']>$now||($id==='backlog'&&$l['checkpoint']>=$root['target']&&!$l['window'])){continue;}$due[$id]=$l['next_due'];}
  $point_due=$root['kev_refresh']['next_due']<=$now;if(!$due&&!$point_due){break;}
  // First slot guarantees historical progress. Subsequent slots serve due fresh lanes.
  if(!$done&&isset($due['backlog'])){$id='backlog';}else{$fresh=array_diff_key($due,['backlog'=>true]);if($fresh){asort($fresh,SORT_NUMERIC);$id=array_key_first($fresh);}elseif($point_due){cdra_nvd_dual_kev($service);$done[]='fresh_kev';continue;}else{$id=array_key_first($due);}}
  cdra_nvd_dual_step($service,$id);$done[]=$id;
 }
 $root=$s->get('nvd_dual');$fm=$root['lanes']['fresh_modified']['checkpoint'];$fp=$root['lanes']['fresh_published']['checkpoint'];if($root['lanes']['backlog']['checkpoint']>=$root['target']&&$root['fresh_origin']<=$root['target']&&$fm!==null&&$fp!==null){$s->put('nvd_checkpoint',max((int)$s->get('nvd_checkpoint'),min($fm,$fp)));}$h=$s->get('health:nvd',[]);$h['nvd_streams']=cdra_nvd_dual_view($root);$h['job']='Idle';$h['next_due']=max(time()+1,cdra_nvd_dual_next($root,time()),(int)$s->get('nvd_request_after',0));$h['last_run_requests']=$service->requests;
 $errors=array_filter(array_merge(array_column($root['lanes'],'error'),[$root['kev_refresh']['error']]));$h['last_error']=$errors?reset($errors):'';$h['job']=$errors?'Failed':'Idle';$h['failures']=0;$h['catchup_pending']=$root['lanes']['backlog']['checkpoint']<$root['target'];$h['checkpoint_age']=max(0,time()-(int)$s->get('nvd_checkpoint'));
 foreach($service->nvd_measure as $key=>$value){$root['metrics'][$key]=($root['metrics'][$key]??0)+$value;}$root['metrics']['last_run_at']=time();$root['metrics']['peak_memory_bytes']=memory_get_peak_usage(true);$s->put('nvd_dual',$root);$h['nvd_streams']=cdra_nvd_dual_view($root);$h['nvd_run_metrics']=$service->nvd_measure;$s->put('health:nvd',$h);$w=$root['lanes']['backlog']['window'];if($w){$s->put('nvd_window',['start'=>gmdate('Y-m-d\TH:i:s\Z',$w['start']),'end'=>gmdate('Y-m-d\TH:i:s\Z',$w['end']),'strategy'=>'verified_pagination_v2','index'=>0,'total'=>null,'time_progress'=>['covered_until'=>gmdate('Y-m-d\TH:i:s\Z',$w['covered_until']),'target_end'=>gmdate('Y-m-d\TH:i:s\Z',$w['end']),'certified_unique'=>$w['verified_rows'],'completed_slices'=>count($w['certificates']),'pending_slices'=>count($w['pending']),'probes'=>$root['metrics']['api_requests']??0]]);}
}
