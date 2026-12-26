<?php
/** Bounded NVD index. Retirement requires a complete response and verified private recovery file. */
defined('ABSPATH') || exit;
function cdra_nvd_capacity(){return 10000;}
function cdra_common_capacity(){return 12000;}
function cdra_official_sources(){return ['cisa-advisories','cert-eu','msrc'];}
function cdra_official_source($source){return in_array($source,cdra_official_sources(),true);}
function cdra_official_capacity(){return 1000;}
function cdra_other_capacity(){return cdra_common_capacity()+count(cdra_official_sources())*cdra_official_capacity();}
function cdra_common_count($s,$nonkev=false){
 $excluded="'nvd','cisa-advisories','cert-eu','msrc'".($nonkev?",'kev'":"");$n=(int)$s->db->get_var("SELECT COUNT(*) FROM {$s->prefix}items WHERE source NOT IN ($excluded)");cdra_need(!$s->db->last_error,'database_read');return $n;
}
function cdra_read_capacity(){return cdra_nvd_capacity()+cdra_other_capacity();}
function cdra_response_limit($source,$query,$format){
 if($source==='nvd'&&cdra_nvd_page_cap($query)===2000){return 8388608;}
 return in_array($format,['rss','arxiv'],true)?2097152:4194304;
}
function cdra_nvd_retirement_backup($s,$ids){
 $dir=$s->retention_backup_dir;
 cdra_need(is_dir($dir)&&!is_link($dir)&&realpath($dir)===$dir&&(fileperms($dir)&0077)===0,'nvd_backup_directory');
 $archive_guard=cdra_archive_guard($s,$dir);
 $name='nvd-'.gmdate('Ymd\THis\Z').'-'.bin2hex(random_bytes(8)).'.jsonl.gz';$path=$dir.'/'.$name;
 $raw=fopen($path,'xb');cdra_need($raw!==false,'nvd_backup_create');fclose($raw);chmod($path,0600);cdra_archive_created($archive_guard,$path);
 $out=gzopen($path,'wb6');cdra_need($out!==false,'nvd_backup_open');$counts=['items'=>0,'aliases'=>0,'cves'=>0];$expected=hash_init('sha256');
 try{
  foreach(array_chunk($ids,50) as $chunk){$in=implode(',',array_map('intval',$chunk));
   foreach(['items'=>'id','aliases'=>'item_id','cves'=>'item_id'] as $table=>$column){
    $order=$table==='items'?'id':($table==='aliases'?'item_id,source,source_key':'item_id,cve');
    $rows=$s->db->get_results("SELECT * FROM {$s->prefix}$table WHERE $column IN ($in) ORDER BY $order",ARRAY_A);cdra_need(!$s->db->last_error&&is_array($rows),'nvd_backup_read');
    foreach($rows as $row){$line=cdra_json(['table'=>$table,'row'=>$row])."\n";cdra_need(cdra_archive_gzwrite($archive_guard,$out,$line)===strlen($line),'nvd_backup_write');hash_update($expected,$line);$counts[$table]++;}
   }
  }
 }finally{gzclose($out);}
 cdra_need($counts['items']===count($ids),'nvd_backup_count');$expected=hash_final($expected);$file_hash=hash_file('sha256',$path);
 // Restore exactly the saved rows into isolated TEMPORARY tables before deletion.
 $tmp=$s->prefix.'restore_'.bin2hex(random_bytes(5)).'_';$created=[];$input=null;$actual=hash_init('sha256');$restored=['items'=>0,'aliases'=>0,'cves'=>0];
 try{
  foreach(array_keys($counts) as $table){$s->query("CREATE TEMPORARY TABLE {$tmp}$table LIKE {$s->prefix}$table");$created[]=$table;}
  $input=gzopen($path,'rb');cdra_need($input!==false,'nvd_backup_verify_open');
  while(!gzeof($input)){
   $line=gzgets($input,1048577);if($line===false){break;}cdra_need(strlen($line)<=1048576&&str_ends_with($line,"\n"),'nvd_backup_line');
   $entry=json_decode($line,true,64,JSON_THROW_ON_ERROR);$table=$entry['table']??'';$row=$entry['row']??null;cdra_need(isset($counts[$table])&&is_array($row),'nvd_backup_schema');
   cdra_need($s->db->insert($tmp.$table,$row)!==false,'nvd_backup_restore');
   if($table==='items'){$where=$s->db->prepare('id=%d',(int)$row['id']);}
   elseif($table==='aliases'){$where=$s->db->prepare('source=%s AND source_key=%s',$row['source'],$row['source_key']);}
   else{$where=$s->db->prepare('item_id=%d AND cve=%s',(int)$row['item_id'],$row['cve']);}
   $copy=$s->db->get_row("SELECT * FROM {$tmp}$table WHERE $where",ARRAY_A);cdra_need(!$s->db->last_error&&$copy===$row,'nvd_backup_restore_mismatch');
   hash_update($actual,cdra_json(['table'=>$table,'row'=>$copy])."\n");$restored[$table]++;
  }
  cdra_need($counts===$restored&&hash_equals($expected,hash_final($actual))&&hash_equals($file_hash,hash_file('sha256',$path)),'nvd_backup_verification');
 }finally{
  if(is_resource($input)){gzclose($input);}foreach(array_reverse($created) as $table){$s->query("DROP TEMPORARY TABLE {$tmp}$table");}
 }
 $proof=['file'=>$name,'sha256'=>$file_hash,'rows'=>$counts,'restore_verified'=>true];cdra_archive_complete($archive_guard,$path,$proof);return $proof;
}
function cdra_nvd_prune($s){
 $excess=$s->count('nvd')-cdra_nvd_capacity();if($excess<=0){return 0;}
 cdra_need($s->nvd_retention_active()&&$excess<=5000,'nvd_retention_context');
 // Protected rows are excluded, rather than making a protected oldest row block all retention.
 $where=["i.source='nvd'","i.editorial_status='new'","i.manual_priority IS NULL","i.approved_hash IS NULL","NOT EXISTS (SELECT 1 FROM {$s->prefix}cves nc JOIN {$s->prefix}cves kc ON kc.cve=nc.cve JOIN {$s->prefix}items k ON k.id=kc.item_id WHERE nc.item_id=i.id AND k.source='kev' AND k.active=1)"];
 foreach(['events','discovery','categories','discovery_audit'] as $table){$exists=$s->db->get_var($s->db->prepare('SHOW TABLES LIKE %s',$s->db->esc_like($s->prefix.$table)));cdra_need(!$s->db->last_error,'database_read');if($table==='events'||$exists){$where[]="NOT EXISTS (SELECT 1 FROM {$s->prefix}$table ref WHERE ref.item_id=i.id)";}}
 $jobs=$s->db->prefix.'cdca_jobs';if($s->db->get_var($s->db->prepare('SHOW TABLES LIKE %s',$s->db->esc_like($jobs)))){$where[]="NOT EXISTS (SELECT 1 FROM $jobs j WHERE j.research_item=i.id)";}
 $victims=$s->db->get_results("SELECT i.id,i.source_id,i.published FROM {$s->prefix}items i WHERE ".implode(' AND ',$where)." ORDER BY i.published ASC,i.source_id ASC,i.id ASC LIMIT ".(int)$excess.' FOR UPDATE',ARRAY_A);
 cdra_need(!$s->db->last_error&&count($victims)===$excess,'nvd_retention_protected_capacity');
 $ids=array_map(static fn($v)=>(int)$v['id'],$victims);$in=implode(',',$ids);

 $proof=cdra_nvd_retirement_backup($s,$ids);
 foreach(['aliases','cves'] as $table){$s->query("DELETE FROM {$s->prefix}$table WHERE item_id IN ($in)");}
 cdra_need($s->query("DELETE FROM {$s->prefix}items WHERE source='nvd' AND id IN ($in)")===$excess,'nvd_retention_delete');
 cdra_need($s->count('nvd')===cdra_nvd_capacity(),'nvd_retention_count');
 $previous=$s->get('nvd_retention',[]);$s->put('nvd_retention',['mode'=>'rolling_publication_date','limit'=>cdra_nvd_capacity(),'evicted_total'=>(int)($previous['evicted_total']??0)+$excess,'last_evicted'=>$excess,'at'=>time(),'backup'=>$proof]);
 for($i=0;$i<$excess;$i++){$s->metric('nvd','evicted');}return $excess;
}
