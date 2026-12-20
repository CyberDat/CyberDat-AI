<?php
declare(strict_types=1);
// Reuse the pinned *real* WordPress dbDelta and isolated DB adapter. It also reruns the v1/C2 baseline migration suite.
require __DIR__.'/content-c2-migrations.test.php';
require_once __DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/auto-import.php';
$p='c2auto_migration_';$names=['control','imports','audit','summaries'];$checks=[];
function autoMigrationCheck($id,$yes){global $checks;if(!$yes){throw new RuntimeException('FAIL '.$id);}$checks[]=$id;}
try{
 $ddls=CDCA_C2_Auto_Import::schemas($p,'DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');$tables=[];foreach($ddls as $ddl){preg_match('/CREATE TABLE (\w+)/',$ddl,$m);$tables[]=$m[1];$wpdb->query('DROP TABLE IF EXISTS '.$m[1]);}
 $plan=[];foreach($ddls as $ddl){$plan=array_merge($plan,dbDelta($ddl));}autoMigrationCheck('clean-eight-tables',count($plan)===8);
 $before=[];foreach($tables as $t){$before[$t]=$wpdb->get_results('SHOW FULL COLUMNS FROM '.$t,ARRAY_A);}
 $again=[];foreach($ddls as $ddl){$again=array_merge($again,dbDelta($ddl,false));}if($again){fwrite(STDERR,json_encode($again)."\n");}autoMigrationCheck('repeat-zero-ddl',$again===[]);
 $after=[];foreach($tables as $t){$after[$t]=$wpdb->get_results('SHOW FULL COLUMNS FROM '.$t,ARRAY_A);}autoMigrationCheck('all-column-definitions-unchanged',$before===$after);
 $expected=[['product_sha256','vendor','product','status','data','revision','updated'],['id','product_sha256','action','actor','data','created'],['cve','input_hash','status','selected_identity_sha256','data','revision','updated'],['job_id','research_item','cve','source_hash','product_sha256','bulletin_group_sha256','created'],['id','enabled','daily_limit','summary_time','revision','updated'],['id','job_id','research_item','identity_key','source_hash','created','local_day','assessment'],['id','research_item','source_hash','decision','code','detail','actor','created'],['local_day','event_json','created']];foreach($tables as $i=>$t){autoMigrationCheck('fields-'.$i,array_column($before[$t],'Field')===$expected[$i]);foreach($before[$t] as $column){autoMigrationCheck('not-null-'.$i.'-'.$column['Field'],$column['Null']==='NO');}}
 echo json_encode(['status'=>'PASS','auto_migration_checks'=>count($checks),'dbDelta_repeat_plan'=>$again]),"\n";
}finally{foreach($tables??[] as $t){$wpdb->query('DROP TABLE IF EXISTS '.$t);}}
