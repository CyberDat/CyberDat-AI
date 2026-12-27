<?php
/** A new request per case, including the real per-request projection memo. */
define('ABSPATH',__DIR__);$case=$argv[1]??'mix';$now=time();$dir=sys_get_temp_dir().'/feed-mix-'.bin2hex(random_bytes(6));mkdir($dir,0700);define('CYBERDAT_LIVE_FEED_CACHE_DIR',$dir);
function fixture_row($i,$source='nvd',$age=0){return ['id'=>'CVE-2026-'.(10000+$i),'source'=>$source,'title'=>$source==='nvd'?'CVE-2026-'.(10000+$i):'Official advisory '.$i,'summary'=>'Example Router allows attackers to read files.','severity'=>'High','published'=>gmdate('Y-m-d H:i:s',$GLOBALS['now']-$age),'url'=>'https://example.org/'.$source.'/'.$i,'cve_ids'=>['CVE-2026-'.(10000+$i)]];}
$projection=['feed'=>[],'generated_at'=>$now,'_revision'=>str_repeat('a',64),'chart_series'=>[]];$nvd=[];
for($i=1;$i<=($case==='fill-other'?1:30);++$i){$nvd[]=fixture_row($i,'nvd',$i);}
for($i=101;$i<=($case==='fill-nvd'?103:($case==='kev'?107:130));++$i){$projection['feed'][]=fixture_row($i,'cert-eu',200+$i);}
if($case==='kev'){$projection['feed'][]=fixture_row(1,'kev',2000);}
$cache=['schema'=>1,'revision'=>$case==='stale'?str_repeat('b',64):$projection['_revision'],'generated_at'=>$now,'items'=>$nvd];file_put_contents($dir.'/nvd.json',json_encode($cache));
function cyberdat_research_dashboard(){return $GLOBALS['projection'];}
require __DIR__.'/lib/theme-stubs.php';
try{
 $rows=cyberdat_live_feed();$n=count(array_filter($rows,static fn($r)=>str_starts_with($r['source'],'NVD')));
 if(count($rows)!==20){throw new RuntimeException('20 rows');}
 $want=$case==='fill-other'?1:($case==='fill-nvd'?17:12);if($n!==$want){throw new RuntimeException('Quota '.$case.' '.$n);}
 if($case==='kev'&&(count(array_filter($rows,static fn($r)=>$r['id']==='kev:CVE-2026-10001'))!==1||count(array_filter($rows,static fn($r)=>$r['id']==='nvd:CVE-2026-10001')))){throw new RuntimeException('KEV priority');}
 for($i=1;$i<count($rows);++$i){if($rows[$i-1]['time']<$rows[$i]['time']){throw new RuntimeException('Date order');}}
 if($rows[0]['time']!==$now-($case==='kev'?2:1)){throw new RuntimeException('Source timestamp');}
 if(cyberdat_live_feed_fresh()!==($case!=='stale')){throw new RuntimeException('Honest freshness marker');}
 echo 'PASS live-feed mix: '.$case."\n";
}finally{unlink($dir.'/nvd.json');rmdir($dir);}
