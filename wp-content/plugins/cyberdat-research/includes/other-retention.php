<?php
/** Same-source retirement only; no NVD, KEV, scheduler or UI mutation. */
defined('ABSPATH') || exit;
function cdra_other_source_capacity($source){
 cdra_need($source!=='nvd'&&$source!=='kev'&&(isset(cdra_sources()[$source])||isset(cdra_discovery_registry()[$source])),'other_retention_source');
 return cdra_official_source($source)?cdra_official_capacity():($source==='crossref'?6500:($source==='arxiv'?1000:500));
}
function cdra_other_pool_limit($s,$source){
 $counts=[];foreach($s->db->get_results("SELECT source,COUNT(*) n FROM {$s->prefix}items WHERE source<>'nvd' GROUP BY source",ARRAY_A) as $r){$counts[$r['source']]=(int)$r['n'];}cdra_need(!$s->db->last_error,'database_read');
 $reserve=0;foreach(cdra_sources()+cdra_discovery_registry() as $id=>$spec){if(cdra_official_source($id)||in_array($id,['nvd','kev',$source],true)){continue;}if(isset(cdra_sources()[$id])||cdra_discovery_enabled($id,$s)){$reserve+=max(0,25-($counts[$id]??0));}}
 return max(0,min(9000,cdra_common_capacity()-($counts['kev']??0))-$reserve);
}
function cdra_other_archive_dir($s){return $s->other_backup_dir;}
function cdra_other_recovery($s,$sets){
 $dir=cdra_other_archive_dir($s);cdra_need(is_dir($dir)&&!is_link($dir)&&realpath($dir)===$dir&&(fileperms($dir)&0077)===0,'other_archive_directory');
 $files=glob($dir.'/*');$bytes=0;foreach($files as $f){cdra_need(is_file($f)&&!is_link($f),'other_archive_entry');$bytes+=filesize($f);}
 $archive_guard=cdra_archive_guard($s,$dir);
 $name='other-'.gmdate('Ymd\THis\Z').'-'.bin2hex(random_bytes(8)).'.jsonl.gz';$path=$dir.'/'.$name;$raw=fopen($path,'xb');cdra_need($raw!==false,'other_archive_create');fclose($raw);chmod($path,0600);cdra_archive_created($archive_guard,$path);$out=gzopen($path,'wb6');cdra_need($out!==false,'other_archive_open');$hash=hash_init('sha256');$counts=[];$written=0;$ok=false;
 $allowed=['items','aliases','cves','discovery','categories','identifiers','discovery_audit','state'];
 try{
  foreach($sets as $set){$table=$set['table'];cdra_need(in_array($table,$allowed,true),'other_archive_table');$rows=$s->db->get_results("SELECT * FROM {$s->prefix}$table WHERE {$set['where']} ORDER BY {$set['order']}",ARRAY_A);cdra_need(!$s->db->last_error&&is_array($rows),'other_archive_read');
   foreach($rows as $row){$line=cdra_json(['table'=>$table,'row'=>$row])."\n";$written+=strlen($line);cdra_need(strlen($line)<=8388608,'other_archive_line_capacity');cdra_need(cdra_archive_gzwrite($archive_guard,$out,$line)===strlen($line),'other_archive_write');hash_update($hash,$line);$counts[$table]=($counts[$table]??0)+1;}
   unset($rows);
  }
  cdra_need(gzclose($out),'other_archive_close');$out=null;$fd=fopen($path,'rb');try{cdra_need($fd!==false&&fsync($fd),'other_archive_fsync');}finally{if(is_resource($fd)){fclose($fd);}}
  $proof=['file'=>$name,'sha256'=>hash_file('sha256',$path),'rows'=>$counts,'content_sha256'=>hash_final($hash)];cdra_other_verify_archive($s,$proof);$proof['restore_verified']=true;cdra_archive_complete($archive_guard,$path,$proof);$ok=true;return $proof;
 }finally{if(is_resource($out)){gzclose($out);}if(!$ok&&is_file($path)){unlink($path);}}
}
function cdra_other_verify_archive($s,$proof){
 cdra_need(is_array($proof)&&preg_match('/^other-[0-9TZ]+-[a-f0-9]{16}\.jsonl\.gz$/D',$proof['file']??''),'other_archive_identity');$path=cdra_other_archive_dir($s).'/'.$proof['file'];cdra_need(is_file($path)&&!is_link($path)&&hash_equals($proof['sha256'],hash_file('sha256',$path)),'other_archive_checksum');
 $tmp=$s->prefix.'restore_other_'.bin2hex(random_bytes(4)).'_';$made=[];$counts=[];$hash=hash_init('sha256');$input=null;
 $keys=['items'=>['id'],'aliases'=>['source','source_key'],'cves'=>['item_id','cve'],'discovery'=>['item_id'],'categories'=>['item_id','category'],'identifiers'=>['kind','identifier'],'discovery_audit'=>['id'],'state'=>['state_key']];
 try{
  foreach($proof['rows'] as $t=>$n){cdra_need(isset($keys[$t])&&is_int($n)&&$n>0,'other_archive_schema');$s->query("CREATE TEMPORARY TABLE {$tmp}$t LIKE {$s->prefix}$t");$made[]=$t;}
  $input=gzopen($path,'rb');cdra_need($input!==false,'other_archive_verify_open');
  while(!gzeof($input)){$line=gzgets($input,8388609);if($line===false){break;}cdra_need(strlen($line)<=8388608&&str_ends_with($line,"\n"),'other_archive_line');$e=json_decode($line,true,64,JSON_THROW_ON_ERROR);$t=$e['table']??'';$row=$e['row']??null;cdra_need(in_array($t,$made,true)&&is_array($row),'other_archive_schema');cdra_need($s->db->insert($tmp.$t,$row)!==false,'other_archive_restore');$where=[];$args=[];foreach($keys[$t] as $k){cdra_need(isset($row[$k]),'other_archive_primary_key');$where[]="`$k`=%s";$args[]=$row[$k];}$copy=$s->db->get_row($s->db->prepare("SELECT * FROM {$tmp}$t WHERE ".implode(' AND ',$where),...$args),ARRAY_A);cdra_need(!$s->db->last_error&&$copy===$row,'other_archive_restore_mismatch');hash_update($hash,cdra_json(['table'=>$t,'row'=>$copy])."\n");$counts[$t]=($counts[$t]??0)+1;}
  cdra_need($counts===$proof['rows']&&hash_equals($proof['content_sha256'],hash_final($hash))&&hash_equals($proof['sha256'],hash_file('sha256',$path)),'other_archive_verification');return $counts;
 }finally{if(is_resource($input)){gzclose($input);}foreach(array_reverse($made) as $t){$s->query("DROP TEMPORARY TABLE {$tmp}$t");}}
}
function cdra_other_candidate_where($s,$source){
 $p=$s->prefix;$where=["i.source=%s","i.editorial_status='new'","i.manual_priority IS NULL","i.approved_hash IS NULL","i.kev_confirmed=0",
  "NOT EXISTS(SELECT 1 FROM {$p}events e WHERE e.item_id=i.id)",
  "NOT EXISTS(SELECT 1 FROM {$p}discovery_audit a WHERE a.item_id=i.id AND (a.actor<>0 OR a.action<>'discovered'))",
  "NOT EXISTS(SELECT 1 FROM {$p}discovery d WHERE d.item_id=i.id AND (d.manual_group<>0 OR (JSON_EXTRACT(d.metadata,'$.manual_categories') IS NOT NULL AND JSON_TYPE(JSON_EXTRACT(d.metadata,'$.manual_categories'))<>'NULL') OR (SELECT COUNT(*) FROM {$p}discovery peer WHERE peer.topic_id=d.topic_id)>1))",
  "NOT EXISTS(SELECT 1 FROM {$p}cves c JOIN {$p}cves x ON x.cve=c.cve JOIN {$p}items j ON j.id=x.item_id WHERE c.item_id=i.id AND j.id<>i.id AND (j.source='kev' OR j.editorial_status<>'new' OR j.manual_priority IS NOT NULL OR j.approved_hash IS NOT NULL OR EXISTS(SELECT 1 FROM {$p}events ev WHERE ev.item_id=j.id)))"];
 foreach(['jobs','enrichments','evidence'] as $t){$name=$s->db->prefix.'cdca_'.$t;$columns=$s->db->get_col("SHOW COLUMNS FROM $name");cdra_need(!$s->db->last_error&&in_array('research_item',$columns,true)&&($t!=='jobs'||!array_diff(['topic_id','brief'],$columns)),'other_retention_dependency_schema');{$extra=$t==='jobs'?" OR r.topic_id IN (SELECT topic_id FROM {$p}discovery WHERE item_id=i.id) OR JSON_CONTAINS(COALESCE(JSON_EXTRACT(r.brief,'$.evidence.sources[*].research_item_id'),'[]'),CAST(i.id AS CHAR)) OR JSON_CONTAINS(COALESCE(JSON_EXTRACT(r.brief,'$.evidence.sources[*].research_item_id'),'[]'),JSON_QUOTE(CAST(i.id AS CHAR)))":'';$where[]="NOT EXISTS(SELECT 1 FROM $name r WHERE r.research_item=i.id$extra)";}}
 $keep=$s->other_retention_keep_ids();if($keep){$where[]='i.id NOT IN ('.implode(',',array_map('intval',$keep)).')';}
 return $s->db->prepare(implode(' AND ',$where),$source);
}
function cdra_other_excess($s,$source){
 $own=max(0,$s->count($source)-cdra_other_source_capacity($source));
 if(cdra_official_source($source)){return $own;}
 return max($own,cdra_common_count($s,true)-cdra_other_pool_limit($s,$source),cdra_common_count($s)-cdra_common_capacity());
}
function cdra_other_prune($s,$source){
 $cap=cdra_other_source_capacity($source);$excess=cdra_other_excess($s,$source);if(!$excess){return 0;}
 cdra_need($s->other_retention_active($source)&&$excess<=500,'other_retention_batch_capacity');$where=cdra_other_candidate_where($s,$source);$candidates=$s->db->get_results("SELECT i.id,i.canonical_url,i.published FROM {$s->prefix}items i LEFT JOIN {$s->prefix}discovery lock_d ON lock_d.item_id=i.id WHERE $where AND (lock_d.item_id IS NULL OR (lock_d.manual_group=0 AND (JSON_EXTRACT(lock_d.metadata,'$.manual_categories') IS NULL OR JSON_TYPE(JSON_EXTRACT(lock_d.metadata,'$.manual_categories'))='NULL'))) ORDER BY i.published,i.source_id,i.id LIMIT 7000 FOR UPDATE",ARRAY_A);cdra_need(!$s->db->last_error,'database_read');
 // Reverse source references are not indexed. Scan only the small references projection in bounded chunks,
 // once per retirement batch, rather than loading all payloads or running an unbounded correlated JSON scan.
 $byurl=[];foreach($candidates as $r){$byurl[$r['canonical_url']][(int)$r['id']]=true;}$linked=[];
 for($offset=0;$offset<cdra_read_capacity()+500;$offset+=100){$rows=$s->db->get_results($s->db->prepare("SELECT id,JSON_EXTRACT(payload,'$.references') refs FROM {$s->prefix}items ORDER BY id LIMIT 100 OFFSET %d",$offset),ARRAY_A);cdra_need(!$s->db->last_error,'database_read');if(!$rows){break;}foreach($rows as $r){$refs=json_decode($r['refs']??'[]',true,64,JSON_THROW_ON_ERROR);cdra_need(is_array($refs),'other_retention_reference_schema');foreach($refs as $url){if(is_string($url)&&isset($byurl[$url])){foreach($byurl[$url] as $id=>$yes){if($id!==(int)$r['id']){$linked[$id]=true;}}}}}}
 $victims=[];foreach($candidates as $r){if(!isset($linked[(int)$r['id']])){$victims[]=(int)$r['id'];if(count($victims)===$excess){break;}}}cdra_need(count($victims)===$excess,'other_retention_protected_capacity');
 $sets=[];$ids=implode(',',$victims);$topics="SELECT topic_id FROM {$s->prefix}discovery WHERE item_id IN ($ids)";
 foreach(array_chunk($victims,50) as $chunk){$in=implode(',',$chunk);foreach(['items'=>['id','id'],'aliases'=>['item_id','item_id,source,source_key'],'cves'=>['item_id','item_id,cve'],'discovery'=>['item_id','item_id'],'categories'=>['item_id','item_id,category'],'discovery_audit'=>['item_id','id']] as $table=>$q){$sets[]=['table'=>$table,'where'=>"{$q[0]} IN ($in)",'order'=>$q[1]];}}
 $sets[]=['table'=>'identifiers','where'=>"topic_id IN ($topics)",'order'=>'kind,identifier'];$proof=cdra_other_recovery($s,$sets);cdra_need(($proof['rows']['items']??0)===$excess,'other_archive_item_count');
 $s->query("DELETE FROM {$s->prefix}identifiers WHERE topic_id IN ($topics)");foreach(['aliases','cves','categories','discovery_audit','discovery'] as $t){$s->query("DELETE FROM {$s->prefix}$t WHERE item_id IN ($ids)");}
 cdra_need($s->query($s->db->prepare("DELETE FROM {$s->prefix}items WHERE source=%s AND id IN ($ids)",$source))===$excess,'other_retention_delete');cdra_need($s->other_count()<=cdra_other_capacity()&&$s->count($source)<=$cap,'other_retention_count');
 $previous=$s->get('retention:'.$source,[]);$s->put('retention:'.$source,['schema'=>1,'limit'=>$cap,'shared_nonkev_limit'=>9000,'official_reserved_per_source'=>cdra_official_capacity(),'kev_reserved'=>3000,'at'=>time(),'last_evicted'=>$excess,'evicted_total'=>(int)($previous['evicted_total']??0)+$excess,'rule'=>'same-source oldest publication; all editorial, dependent, linked and KEV records protected','backup'=>$proof]);for($n=0;$n<$excess;$n++){$s->metric($source,'evicted');}return $excess;
}
