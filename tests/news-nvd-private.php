<?php
/** Optional owner-local data only; never commit the input or output. */
define('ABSPATH',__DIR__);
function add_action(...$a){}
function add_filter(...$a){}
function cyberdat_kev_view(){return [];}
require $argv[1].'/wp-content/themes/cyberdat/inc/home-signals.php';
$rows=json_decode(file_get_contents($argv[2]),true,512,JSON_THROW_ON_ERROR);$out=[];
foreach($rows as $record){$p=$record['payload'];$item=['id'=>$record['id'],'source'=>'nvd','severity'=>$record['severity'],'title'=>$p['original_title'],'summary'=>$p['summary'],'cve_ids'=>$p['cve_ids']??[]];$out[]=['id'=>$record['id'],'cve'=>$p['cve_ids'][0]??$p['source_id'],'severity'=>$record['severity'],'summary'=>$item['summary'],'text'=>cyberdat_signal_text($item)];}
echo json_encode($out,JSON_THROW_ON_ERROR);
