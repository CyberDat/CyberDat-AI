<?php
/** Verified archives and source-shelf compatibility entry points; NVD unchanged. */
defined('ABSPATH') || exit;
function cdra_other_source_capacity($source){return cdra_shelf_policy($source)['records'];}
function cdra_other_pool_limit($s,$source){return cdra_shelf_policy($source)['records'];}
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
function cdra_other_prune($s,$source){return cdra_shelf_prune($s,$source,$s->other_retention_keep_ids());}
