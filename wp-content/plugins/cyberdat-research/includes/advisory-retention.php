<?php
/** Legacy advisory archive reader; pruning delegates to the common source-shelf policy. */
defined('ABSPATH') || exit;
function cdra_advisory_capacity($source){cdra_need(in_array($source,['cisa-advisories','msrc'],true),'advisory_source');return cdra_shelf_policy($source)['records'];}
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

function cdra_advisory_prune($s,$source,$incoming){cdra_advisory_capacity($source);return cdra_shelf_prune($s,$source,$s->other_retention_keep_ids());}
