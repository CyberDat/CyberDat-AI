<?php
// The journal line of a collection is found again from the job that was made of it. Synthetic records; zero network.
require_once $p.'/includes/bulletin-reason.php';
$bjMade=$db->get_results("SELECT j.id,a.research_item,a.source_hash FROM {$prefix}jobs j JOIN {$prefix}c2_import_audit a ON a.research_item=j.research_item AND a.source_hash=j.source_hash AND a.decision='article' ORDER BY j.id DESC LIMIT 1",ARRAY_A);
ok('journal-shares-the-key-of-the-job',count($bjMade)===1);$bjJob=$s->read((int)$bjMade[0]['id']);
$bjLine=static fn(string $url)=>$db->insert($prefix.'c2_import_audit',['research_item'=>$bjMade[0]['research_item'],'source_hash'=>$bjMade[0]['source_hash'],'decision'=>'pending','code'=>'BULLETIN_SOURCES','detail'=>cdca_json(['sources'=>[['url'=>$url,'from'=>$url,'role'=>'vendor_advisory','result'=>'HTTP_ERROR','http'=>403]]]),'actor'=>'system','created'=>$now]);
ok('journal-of-older-material-is-empty',cdca_bulletin_journal($s,$bjJob)===null);
$bjLine('https://vendor.example/first');$bjLine('https://vendor.example/last');$bjRead=cdca_bulletin_journal($s,$bjJob);
ok('journal-gives-the-last-collection',count($bjRead??[])===1&&$bjRead[0]['url']==='https://vendor.example/last');
ok('journal-reason-reaches-the-editor',str_contains(cdca_bulletin_missing(['reference_links'=>[]],$bjRead)[0][1],'403')&&cdca_bulletin_missing(['reference_links'=>[]],$bjRead)[0][0]==='https://vendor.example/last');
$db->query("DELETE FROM {$prefix}c2_import_audit WHERE code='BULLETIN_SOURCES' AND detail LIKE '%vendor.example%'");
