<?php
/** Same-source bounded advisory retention; NVD/KEV and the shared budgets remain unchanged. */
defined('ABSPATH') || exit;
function cdra_advisory_capacity($source){cdra_need(in_array($source,['cisa-advisories','msrc'],true),'advisory_source');return 500;}
function cdra_advisory_retirement_backup($s,$ids,$source){
 $dir=$s->advisory_backup_dir;
 cdra_need(is_dir($dir)&&!is_link($dir)&&realpath($dir)===$dir&&(fileperms($dir)&0077)===0,'advisory_backup_directory');
 $archive_guard=cdra_archive_guard($s,$dir);
 $name=$source.'-'.gmdate('Ymd\THis\Z').'-'.bin2hex(random_bytes(8)).'.jsonl.gz';$path=$dir.'/'.$name;
 $raw=fopen($path,'xb');cdra_need($raw!==false,'advisory_backup_create');fclose($raw);chmod($path,0600);cdra_archive_created($archive_guard,$path);
 $out=gzopen($path,'wb6');cdra_need($out!==false,'advisory_backup_open');$counts=['items'=>0,'aliases'=>0,'cves'=>0];$expected=hash_init('sha256');
 try{
  foreach(array_chunk($ids,50) as $chunk){$in=implode(',',array_map('intval',$chunk));
   foreach(['items'=>'id','aliases'=>'item_id','cves'=>'item_id'] as $table=>$column){
    $order=$table==='items'?'id':($table==='aliases'?'item_id,source,source_key':'item_id,cve');
    $rows=$s->db->get_results("SELECT * FROM {$s->prefix}$table WHERE $column IN ($in) ORDER BY $order",ARRAY_A);cdra_need(!$s->db->last_error&&is_array($rows),'advisory_backup_read');
    foreach($rows as $row){$line=cdra_json(['table'=>$table,'row'=>$row])."\n";cdra_need(cdra_archive_gzwrite($archive_guard,$out,$line)===strlen($line),'advisory_backup_write');hash_update($expected,$line);$counts[$table]++;}
   }
  }
 }finally{gzclose($out);}
 cdra_need($counts['items']===count($ids),'advisory_backup_count');$expected=hash_final($expected);$file_hash=hash_file('sha256',$path);
 // Restore exactly the saved rows into isolated TEMPORARY tables before deletion.
 $tmp=$s->prefix.'restore_'.bin2hex(random_bytes(5)).'_';$created=[];$input=null;$actual=hash_init('sha256');$restored=['items'=>0,'aliases'=>0,'cves'=>0];
 try{
  foreach(array_keys($counts) as $table){$s->query("CREATE TEMPORARY TABLE {$tmp}$table LIKE {$s->prefix}$table");$created[]=$table;}
  $input=gzopen($path,'rb');cdra_need($input!==false,'advisory_backup_verify_open');
  while(!gzeof($input)){
   $line=gzgets($input,1048577);if($line===false){break;}cdra_need(strlen($line)<=1048576&&str_ends_with($line,"\n"),'advisory_backup_line');
   $entry=json_decode($line,true,64,JSON_THROW_ON_ERROR);$table=$entry['table']??'';$row=$entry['row']??null;cdra_need(isset($counts[$table])&&is_array($row),'advisory_backup_schema');
   cdra_need($s->db->insert($tmp.$table,$row)!==false,'advisory_backup_restore');
   if($table==='items'){$where=$s->db->prepare('id=%d',(int)$row['id']);}
   elseif($table==='aliases'){$where=$s->db->prepare('source=%s AND source_key=%s',$row['source'],$row['source_key']);}
   else{$where=$s->db->prepare('item_id=%d AND cve=%s',(int)$row['item_id'],$row['cve']);}
   $copy=$s->db->get_row("SELECT * FROM {$tmp}$table WHERE $where",ARRAY_A);cdra_need(!$s->db->last_error&&$copy===$row,'advisory_backup_restore_mismatch');
   hash_update($actual,cdra_json(['table'=>$table,'row'=>$copy])."\n");$restored[$table]++;
  }
  cdra_need($counts===$restored&&hash_equals($expected,hash_final($actual))&&hash_equals($file_hash,hash_file('sha256',$path)),'advisory_backup_verification');
 }finally{
  if(is_resource($input)){gzclose($input);}foreach(array_reverse($created) as $table){$s->query("DROP TEMPORARY TABLE {$tmp}$table");}
 }
 $proof=['file'=>$name,'sha256'=>$file_hash,'rows'=>$counts,'restore_verified'=>true];cdra_archive_complete($archive_guard,$path,$proof);return $proof;
}

function cdra_advisory_prune($s,$source,$incoming){
 $cap=cdra_advisory_capacity($source);$excess=max(0,$s->count($source)-$cap,$s->other_count()-cdra_other_capacity());if(!$excess){return 0;}
 cdra_need($s->advisory_retention_active($source)&&$excess<=300,'advisory_retention_context');
 $where=["i.source=%s","i.editorial_status='new'","i.manual_priority IS NULL","i.approved_hash IS NULL"];$args=[$source];
 if($incoming){$where[]='i.source_id NOT IN ('.implode(',',array_fill(0,count($incoming),'%s')).')';$args=array_merge($args,$incoming);}
 foreach(['events','discovery','categories','discovery_audit'] as $table){
  $exists=$s->db->get_var($s->db->prepare('SHOW TABLES LIKE %s',$s->db->esc_like($s->prefix.$table)));
  if($table==='events'||$exists){$where[]="NOT EXISTS (SELECT 1 FROM {$s->prefix}$table r WHERE r.item_id=i.id)";}
 }
 $jobs=$s->db->prefix.'cdca_jobs';if($s->db->get_var($s->db->prepare('SHOW TABLES LIKE %s',$s->db->esc_like($jobs)))){$where[]="NOT EXISTS (SELECT 1 FROM $jobs r WHERE r.research_item=i.id)";}
 $sql="SELECT i.id,i.source_id,i.published FROM {$s->prefix}items i WHERE ".implode(' AND ',$where)." ORDER BY i.published ASC,i.source_id ASC,i.id ASC LIMIT ".(int)$excess.' FOR UPDATE';
 $victims=$s->db->get_results($s->db->prepare($sql,...$args),ARRAY_A);cdra_need(!$s->db->last_error&&count($victims)===$excess,'advisory_retention_protected_capacity');
 $ids=array_map(static fn($r)=>(int)$r['id'],$victims);$proof=cdra_advisory_retirement_backup($s,$ids,$source);$in=implode(',',$ids);
 foreach(['aliases','cves'] as $table){$s->query("DELETE FROM {$s->prefix}$table WHERE item_id IN ($in)");}
 cdra_need($s->query($s->db->prepare("DELETE FROM {$s->prefix}items WHERE source=%s AND id IN ($in)",$source))===$excess,'advisory_retention_delete');
 cdra_need($s->count($source)<=$cap&&$s->other_count()<=cdra_other_capacity(),'advisory_retention_count');
 $old=$s->get('retention:'.$source,[]);$s->put('retention:'.$source,['limit'=>$cap,'at'=>time(),'last_evicted'=>$excess,'evicted_total'=>($old['evicted_total']??0)+$excess,'rule'=>'same-source oldest publication then source ID; incoming/editorial/referenced records protected','backup'=>$proof]);
 for($i=0;$i<$excess;$i++){$s->metric($source,'evicted');}return $excess;
}
