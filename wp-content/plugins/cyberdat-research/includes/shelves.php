<?php
/** Source-isolated logical storage budgets. No NVD policy changes. */
defined('ABSPATH') || exit;
function cdra_shelf_policy($source=null){
 static $policy;if($policy===null){$policy=json_decode(file_get_contents(__DIR__.'/shelves.json'),true,32,JSON_THROW_ON_ERROR);$total=0;foreach($policy as $id=>$p){foreach(['records','kb','overflow_records','overflow_kb'] as $k){cdra_need(is_int($p[$k])&&$p[$k]>0,'shelf_policy');}$total+=$p['records']+$p['overflow_records'];}cdra_need($total===12000,'shelf_total');}
 if($source===null){return $policy;}cdra_need(isset($policy[$source]),'shelf_source');return $policy[$source];
}
function cdra_shelf_cutoff($now){$d=(new DateTimeImmutable('@'.$now))->setTimezone(new DateTimeZone('UTC'));$year=(int)$d->format('Y')-1;$month=(int)$d->format('m');$day=min((int)$d->format('d'),(int)$d->setDate($year,$month,1)->format('t'));return $d->setDate($year,$month,$day)->getTimestamp();}
/** Pure planner shared by dry-run, ingestion and tests. New records get reserved overflow only after old eligible records. */
function cdra_shelf_plan($source,$rows,$now=null,$policy=null){
 $p=$policy??cdra_shelf_policy($source);$now=$now??time();$count=count($rows);$bytes=array_sum(array_column($rows,'bytes'));$before=['records'=>$count,'bytes'=>$bytes];$victims=[];$pending=[];$old=[];$incoming=[];
 foreach($rows as $r){cdra_need(is_int($r['id'])&&$r['id']>0&&is_int($r['bytes'])&&$r['bytes']>=0,'shelf_row');if($r['hard']&&empty($r['deferable_new_kev'])){continue;}
  if($source==='crossref'&&$r['published']<cdra_shelf_cutoff($now)){$victims[]=$r['id'];--$count;$bytes-=$r['bytes'];continue;}
  if(!empty($r['incoming'])){$incoming[]=$r;}else{$old[]=$r;}
 }
 usort($old,static fn($a,$b)=>[$a['soft']?1:0,$a['published'],$a['id']]<=>[$b['soft']?1:0,$b['published'],$b['id']]);
 $need=max(0,$bytes-$p['kb']*1024);$rounded=(int)(ceil($need/10240)*10240);$freed=0;
 foreach($old as $r){if($count<=$p['records']&&$freed>=$rounded){break;}$victims[]=$r['id'];--$count;$bytes-=$r['bytes'];$freed+=$r['bytes'];}
 // A large fresh batch also retires its oldest eligible arrivals; reserve is for protected pressure.
 usort($incoming,static fn($a,$b)=>[$a['published'],$a['id']]<=>[$b['published'],$b['id']]);
 $hard=array_values(array_filter($rows,static fn($r)=>$r['hard']));$protected_pressure=count($hard)>=$p['records']||array_sum(array_column($hard,'bytes'))>=$p['kb']*1024;
 if(!$protected_pressure){while(count($incoming)>1&&($count>$p['records']||$freed<$rounded)){$r=array_shift($incoming);$victims[]=$r['id'];--$count;$bytes-=$r['bytes'];$freed+=$r['bytes'];}}
 // Only current arrivals may be deferred. Protected records are never displaced to make room.
 foreach($incoming as $r){if($count<=$p['records']+$p['overflow_records']&&$bytes<=($p['kb']+$p['overflow_kb'])*1024){break;}$victims[]=$r['id'];$pending[]=$r['id'];--$count;$bytes-=$r['bytes'];}
 cdra_need($count<=$p['records']+$p['overflow_records']&&$bytes<=($p['kb']+$p['overflow_kb'])*1024,'shelf_protected_baseline');
 return ['before'=>$before,'after'=>['records'=>$count,'bytes'=>$bytes],'victims'=>$victims,'pending'=>$pending,'rounded_bytes_required'=>$rounded,'overflow_records'=>max(0,$count-$p['records']),'overflow_bytes'=>max(0,$bytes-$p['kb']*1024),'policy'=>$p];
}
function cdra_shelf_db_rows($s,$source){
 $p=$s->prefix;
 // Logical bytes: canonical item payload + reasons + discovery metadata + auxiliary strings, plus 1 KiB row/index allowance.
 $sql="SELECT i.id,i.canonical_url,i.published,i.source,i.active,i.kev_confirmed,i.editorial_status,i.manual_priority,i.approved_hash,
 OCTET_LENGTH(i.payload)+OCTET_LENGTH(i.reasons)+OCTET_LENGTH(i.canonical_url)+OCTET_LENGTH(i.source_id)+1024
 +COALESCE((SELECT SUM(OCTET_LENGTH(d.metadata)+OCTET_LENGTH(d.topic_id)) FROM {$p}discovery d WHERE d.item_id=i.id),0)
 +COALESCE((SELECT SUM(OCTET_LENGTH(a.source)+OCTET_LENGTH(a.source_key)+32) FROM {$p}aliases a WHERE a.item_id=i.id),0)
 +COALESCE((SELECT SUM(OCTET_LENGTH(c.cve)+16) FROM {$p}cves c WHERE c.item_id=i.id),0)
 +COALESCE((SELECT SUM(OCTET_LENGTH(c.category)+16) FROM {$p}categories c WHERE c.item_id=i.id),0) AS bytes,
 EXISTS(SELECT 1 FROM {$p}events e WHERE e.item_id=i.id) history,
 EXISTS(SELECT 1 FROM {$p}discovery_audit a WHERE a.item_id=i.id AND a.actor<>0) manual_audit,
 EXISTS(SELECT 1 FROM {$p}discovery d WHERE d.item_id=i.id AND (d.manual_group<>0 OR (JSON_EXTRACT(d.metadata,'$.manual_categories') IS NOT NULL AND JSON_TYPE(JSON_EXTRACT(d.metadata,'$.manual_categories'))<>'NULL'))) manual_discovery,
 (SELECT d.topic_id FROM {$p}discovery d WHERE d.item_id=i.id) topic_id
 FROM {$p}items i WHERE i.source=%s ORDER BY i.published,i.id";
 $rows=$s->db->get_results($s->db->prepare($sql,$source),ARRAY_A);cdra_need(!$s->db->last_error&&is_array($rows),'shelf_read');return $rows;
}
/** Read dependency identities from the actual C2 schema, including historical frozen snapshots. */
function cdra_shelf_dependencies($s){
 $ids=[];$topics=[];$prefix=$s->db->prefix.'cdca_';
 $walk=static function($v)use(&$walk,&$ids){if(!is_array($v)){return;}foreach($v as $k=>$x){if(in_array($k,['research_item','research_item_id','research_id','record_id'],true)&&((is_int($x)&&$x>0)||(is_string($x)&&ctype_digit($x)))){$ids[(int)$x]=true;}elseif(is_array($x)){$walk($x);}}};
 foreach(['jobs','enrichments','evidence','c2_snapshots','versions'] as $table){
  $name=$prefix.$table;$exists=$s->db->get_var($s->db->prepare('SHOW TABLES LIKE %s',$s->db->esc_like($name)));cdra_need(!$s->db->last_error,'shelf_dependency_schema');if(!$exists){continue;}
  $columns=$s->db->get_col("SHOW COLUMNS FROM $name");cdra_need(!$s->db->last_error,'shelf_dependency_schema');$selected=array_values(array_intersect(['id','job_id','research_item','topic_id','brief','input_json','legacy_brief','document','payload'],$columns));cdra_need($selected!==[],'shelf_dependency_schema');
  for($offset=0;;$offset+=1){$batch=$s->db->get_results("SELECT ".implode(',',$selected)." FROM $name ORDER BY ".(in_array('id',$columns,true)?'id':(in_array('job_id',$columns,true)?'job_id,revision':'research_item'))." LIMIT 1 OFFSET $offset",ARRAY_A);cdra_need(!$s->db->last_error,'shelf_dependency_read');if(!$batch){break;}foreach($batch as $row){if(!empty($row['research_item'])){$ids[(int)$row['research_item']]=true;}if(!empty($row['topic_id'])){$topics[$row['topic_id']]=true;}foreach(['brief','input_json','legacy_brief','document','payload'] as $field){if(!empty($row[$field])){$walk(json_decode($row[$field],true,128,JSON_THROW_ON_ERROR));}}}}
 }
 return ['ids'=>$ids,'topics'=>$topics];
}
function cdra_shelf_classify($s,$source,$deps=null,$incoming=[],$new_ids=[]){
 $rows=cdra_shelf_db_rows($s,$source);$deps=$deps??cdra_shelf_dependencies($s);$new=array_fill_keys($incoming,true);$brand_new=array_fill_keys($new_ids,true);$byurl=[];foreach($rows as $r){$byurl[$r['canonical_url']][(int)$r['id']]=true;}$linked=[];
 $budget=cdra_shelf_policy($source);if(count($rows)>$budget['records']||array_sum(array_column($rows,'bytes'))>$budget['kb']*1024){
 $last=0;for(;;){$batch=$s->db->get_results($s->db->prepare("SELECT id,JSON_EXTRACT(payload,'$.references') refs FROM {$s->prefix}items WHERE id>%d ORDER BY id LIMIT 200",$last),ARRAY_A);cdra_need(!$s->db->last_error,'shelf_reference_read');if(!$batch){break;}foreach($batch as $r){$last=(int)$r['id'];$refs=json_decode($r['refs']??'[]',true,64,JSON_THROW_ON_ERROR);foreach($refs??[] as $url){if(is_string($url)&&isset($byurl[$url])){foreach($byurl[$url] as $id=>$yes){if($id!==(int)$r['id']){$linked[$id]=true;}}}}}}
 }
 foreach($rows as &$r){$r['id']=(int)$r['id'];$r['bytes']=(int)$r['bytes'];$r['published']=strtotime($r['published'].' UTC');$r['hard']=($source==='kev'&&(int)$r['active']===1)||$r['editorial_status']!=='new'||$r['manual_priority']!==null||$r['approved_hash']!==null||(int)$r['history']>0||(int)$r['manual_audit']>0||(int)$r['manual_discovery']>0||isset($deps['ids'][$r['id']])||isset($deps['topics'][$r['topic_id']??'']);$r['soft']=(int)$r['kev_confirmed']===1||isset($linked[$r['id']]);$r['incoming']=isset($new[$r['id']]);$r['deferable_new_kev']=$source==='kev'&&isset($brand_new[$r['id']])&&$r['editorial_status']==='new'&&$r['manual_priority']===null&&$r['approved_hash']===null&&!(int)$r['history']&&!(int)$r['manual_audit']&&!(int)$r['manual_discovery']&&!isset($deps['ids'][$r['id']])&&!isset($deps['topics'][$r['topic_id']??'']);}unset($r);return $rows;
}
function cdra_shelf_selection_lock($s,$callback){
 $name='cdca_select_'.substr(hash('sha256',$s->db->prefix.'cdca_'),0,32);cdra_need((int)$s->db->get_var($s->db->prepare('SELECT GET_LOCK(%s,5)',$name))===1,'shelf_c2_busy');try{return $callback();}finally{$s->db->get_var($s->db->prepare('SELECT RELEASE_LOCK(%s)',$name));}
}
function cdra_shelf_retire($s,$source,$ids,$pending=[]){
 if(!$ids){return null;}$sets=[];$in=implode(',',array_map('intval',$ids));
 // Keep identifiers still used by a surviving source on the same topic.
 $topics="SELECT DISTINCT topic_id FROM {$s->prefix}discovery WHERE item_id IN ($in)";
 $only="topic_id IN ($topics) AND topic_id NOT IN (SELECT topic_id FROM {$s->prefix}discovery WHERE item_id NOT IN ($in))";
 foreach(array_chunk($ids,50) as $chunk){$small=implode(',',$chunk);foreach(['items'=>['id','id'],'aliases'=>['item_id','item_id,source,source_key'],'cves'=>['item_id','item_id,cve'],'discovery'=>['item_id','item_id'],'categories'=>['item_id','item_id,category'],'discovery_audit'=>['item_id','id']] as $table=>$q){$sets[]=['table'=>$table,'where'=>"{$q[0]} IN ($small)",'order'=>$q[1]];}}
 $sets[]=['table'=>'identifiers','where'=>$only,'order'=>'kind,identifier'];$proof=cdra_other_recovery($s,$sets);cdra_need(($proof['rows']['items']??0)===count($ids),'shelf_archive_count');
 $s->query("DELETE FROM {$s->prefix}identifiers WHERE $only");foreach(['aliases','cves','categories','discovery_audit','discovery'] as $table){$s->query("DELETE FROM {$s->prefix}$table WHERE item_id IN ($in)");}
 cdra_need($s->query($s->db->prepare("DELETE FROM {$s->prefix}items WHERE source=%s AND id IN ($in)",$source))===count($ids),'shelf_delete');
 if($pending){$s->put('shelf_pending:'.$proof['file'],['source'=>$source,'proof'=>$proof,'ids'=>array_values($pending),'created'=>time()]);}
 return $proof;
}
function cdra_shelf_prune($s,$source,$incoming=[]){
 return cdra_shelf_selection_lock($s,function()use($s,$source,$incoming){
  $rows=cdra_shelf_classify($s,$source,null,$incoming,$s->other_retention_new_ids());$plan=cdra_shelf_plan($source,$rows);$proof=cdra_shelf_retire($s,$source,$plan['victims'],$plan['pending']);
  cdra_need($s->other_count()<=12000,'shelf_global_capacity');$old=$s->get('retention:'.$source,[]);$state=['schema'=>2,'at'=>time(),'limit'=>$plan['policy']['records'],'policy'=>$plan['policy'],'records'=>$plan['after']['records'],'bytes'=>$plan['after']['bytes'],'overflow_records'=>$plan['overflow_records'],'overflow_bytes'=>$plan['overflow_bytes'],'last_evicted'=>count($plan['victims']),'evicted_total'=>(int)($old['evicted_total']??0)+count($plan['victims']),'pending_last'=>count($plan['pending']),'backup'=>$proof??($old['backup']??null),'rule'=>'same-source oldest; manual/C2/active KEV hard protected; links/KEV overlap last'];
  $pending_count=(int)$s->db->get_var($s->db->prepare("SELECT COALESCE(SUM(JSON_LENGTH(JSON_EXTRACT(payload,'$.ids'))),0) FROM {$s->prefix}state WHERE state_key LIKE %s AND JSON_UNQUOTE(JSON_EXTRACT(payload,'$.source'))=%s",$s->db->esc_like('shelf_pending:').'%',$source));cdra_need(!$s->db->last_error,'shelf_pending_read');$state['pending_records']=$pending_count;$warn=$plan['overflow_records']>0||$plan['overflow_bytes']>0||$pending_count>0;$state['warning_active']=$warn;$state['warning_since']=$warn?($old['warning_since']??time()):null;
  if($warn&&empty($old['warning_active'])){$s->log($source,'shelf_protected_overflow');}$s->put('retention:'.$source,$state);foreach($plan['victims'] as $_){$s->metric($source,'evicted');}return count($plan['victims']);
 });
}
/** Replay a bounded verified pending archive after space becomes available. No HTTP, no C2 mutations. */
function cdra_shelf_replay($s,$source){
 $key=$s->db->get_var($s->db->prepare("SELECT state_key FROM {$s->prefix}state WHERE state_key LIKE %s AND JSON_UNQUOTE(JSON_EXTRACT(payload,'$.source'))=%s ORDER BY state_key LIMIT 1",$s->db->esc_like('shelf_pending:').'%',$source));cdra_need(!$s->db->last_error,'shelf_pending_read');if(!$key){return 0;}$pending=$s->get($key);$proof=$pending['proof'];cdra_other_verify_archive($s,$proof);$wanted=array_fill_keys($pending['ids'],true);$rows=[];$in=gzopen($s->other_backup_dir.'/'.$proof['file'],'rb');cdra_need($in!==false,'shelf_pending_open');try{while(!gzeof($in)){$line=gzgets($in,8388609);if($line===false){break;}$e=json_decode($line,true,64,JSON_THROW_ON_ERROR);if($e['table']==='items'&&isset($wanted[(int)$e['row']['id']])){$rows[]=$e['row'];if(count($rows)>=5){break;}}}}finally{gzclose($in);}
 $done=[];foreach($rows as $row){$current=$s->db->get_var($s->db->prepare("SELECT id FROM {$s->prefix}items WHERE source=%s AND (source_key=%s OR url_key=%s) LIMIT 1",$source,$row['source_key'],$row['url_key']));cdra_need(!$s->db->last_error,'shelf_pending_read');
  if(!$current){$all=cdra_shelf_db_rows($s,$source);$p=cdra_shelf_policy($source);$bytes=array_sum(array_column($all,'bytes'));if(count($all)>=$p['records']+$p['overflow_records']||$bytes+strlen($row['payload'])*2+4096>($p['kb']+$p['overflow_kb'])*1024){break;}$record=json_decode($row['payload'],true,64,JSON_THROW_ON_ERROR);if($source==='crossref'&&strtotime($row['published'].' UTC')<cdra_shelf_cutoff(time())){$done[]=(int)$row['id'];continue;}if(!empty($record['stream'])){(new CDRA_Discovery_Store($s))->persist($record);}else{$s->upsert($record);}}
  $done[]=(int)$row['id'];
 }
 $pending['ids']=array_values(array_diff($pending['ids'],$done));if($pending['ids']){$s->put($key,$pending);}else{$s->query($s->db->prepare("DELETE FROM {$s->prefix}state WHERE state_key=%s",$key));}$s->metric($source,'replayed');return count($done);
}
function cdra_shelf_admin_status($s){
 echo '<h2>Source storage shelves</h2><p>Normal shelves 11400 + reserved overflow 600 = 12000 non-NVD records. Logical KiB include payload, metadata and row allowance. Pending archives are retried after space is freed.</p><table class="widefat striped"><thead><tr><th>Source</th><th>Records / normal + reserve</th><th>KiB / normal + reserve</th><th>Protected overflow / archive queue</th></tr></thead><tbody>';
 $counts=$s->db->get_results("SELECT source,COUNT(*) n FROM {$s->prefix}items WHERE source<>'nvd' GROUP BY source",ARRAY_A);$by=array_column($counts,'n','source');foreach(cdra_shelf_policy() as $id=>$p){$r=$s->get('retention:'.$id,[]);echo '<tr><td>'.esc_html($id).'</td><td>'.esc_html(($by[$id]??0).' / '.$p['records'].' + '.$p['overflow_records']).'</td><td>'.esc_html((int)ceil(($r['bytes']??0)/1024).' / '.$p['kb'].' + '.$p['overflow_kb']).'</td><td>'.esc_html(($r['overflow_records']??0).' records / '.(int)ceil(($r['overflow_bytes']??0)/1024).' KiB; pending '.($r['pending_records']??0).(!empty($r['warning_active'])?' — Protected capacity: new input is safely archived if needed.':'')).'</td></tr>';}
 echo '</tbody></table>';
}
