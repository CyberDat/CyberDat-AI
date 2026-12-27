<?php
/** Synthetic, no staging source requests. Files live only in a disposable private directory. */
define('ABSPATH',__DIR__);define('WP_CLI',true);
$dir=sys_get_temp_dir().'/live-feed-'.bin2hex(random_bytes(6));mkdir($dir,0700);define('CYBERDAT_LIVE_FEED_CACHE_DIR',$dir);
class WP_CLI {public static $hooks=[];public static function add_hook($name,$callback){self::$hooks[$name]=$callback;}}
$now=time();$revision=str_repeat('a',64);$projection=['feed'=>[],'generated_at'=>$now,'_revision'=>$revision,'chart_series'=>[]];$calls=[];$failure=false;$batches=['High'=>[],'Critical'=>[]];
function cyberdat_research_dashboard(){return $GLOBALS['projection'];}
function cdta_staging(){return true;}
function cdta_filters($q){return $q+['page'=>1];}
function cdta_records($q){$GLOBALS['calls'][]=$q;if($GLOBALS['failure']){throw new RuntimeException('database');}return ['revision'=>$GLOBALS['revision'],'generated_at'=>$GLOBALS['now'],'items'=>$GLOBALS['batches'][$q['value']]];}
function row($i,$source='nvd',$age=0){return ['id'=>'CVE-2026-'.(10000+$i),'source'=>$source,'title'=>$source==='nvd'?'CVE-2026-'.(10000+$i):'Official advisory '.$i,'summary'=>'Example Router before 2.0 allows attackers to read files.','severity'=>'High','published'=>gmdate('Y-m-d H:i:s',$GLOBALS['now']-$age),'url'=>'https://example.org/'.$source.'/'.$i,'cve_ids'=>['CVE-2026-'.(10000+$i)]];}
function batch($r){return ['id'=>$r['id'],'source'=>'nvd','severity'=>$r['severity'],'published'=>$r['published'],'url'=>$r['url'],'title'=>$r['title'],'description'=>$r['summary']];}
require __DIR__.'/lib/theme-stubs.php';
$n=0;function same($a,$b,$why){global $n;++$n;if($a!==$b){throw new RuntimeException($why.' '.json_encode([$a,$b]));}}
try{
 $projection['feed']=[row(1),row(101,'cert-eu',100)];
 same(2,count(cyberdat_live_feed()),'without a cache use the projection');same(0,count($calls),'a visitor never calls records');
 same('after_invoke:cyberdat-research',array_key_first(WP_CLI::$hooks),'existing Research CLI completion hook');
 for($i=1;$i<=30;++$i){$batches['High'][]=batch(row($i,'nvd',$i));}
 same('updated',cyberdat_live_feed_refresh_nvd(),'two severity queries in the background');same(2,count($calls),'one High and one Critical');same(['High','Critical'],array_column($calls,'value'),'bands');same(['severity','severity'],array_column($calls,'group'),'severity group');same(['date_desc','date_desc'],array_column($calls,'sort'),'source date order');same($revision,$calls[1]['revision'],'one Research revision across both queries');
 same(2,count($calls),'background queries counted independently of page rendering');
 $last=file_get_contents($dir.'/nvd.json');$revision=str_repeat('b',64);$projection['_revision']=$revision;$failure=true;
 same('failed',cyberdat_live_feed_refresh_nvd(),'DB failure');same($last,file_get_contents($dir.'/nvd.json'),'last good file retained');
 $failure=false;$batches=['High'=>[],'Critical'=>[]];same('empty',cyberdat_live_feed_refresh_nvd(),'empty result is safe');same($last,file_get_contents($dir.'/nvd.json'),'empty result keeps last good');
 $batches['High']=[batch(row(301))];$lock=fopen($dir.'/refresh.lock','c');flock($lock,LOCK_EX|LOCK_NB);$before=count($calls);same('busy',cyberdat_live_feed_refresh_nvd(),'one refresh only');same($before,count($calls),'busy refresh never queries');flock($lock,LOCK_UN);fclose($lock);
 same('updated',cyberdat_live_feed_refresh_nvd(),'recovery');
 same('unchanged',cyberdat_live_feed_refresh_nvd(),'same projection skips rebuild');
 unlink($dir.'/nvd.json');$batches=['High'=>[],'Critical'=>[]];$projection['feed']=[row(20)];same('empty',cyberdat_live_feed_refresh_nvd(),'empty without previous cache');same(2,count(cyberdat_live_feed()),'empty cache falls back to original request projection');
 same(0,count(cyberdat_live_feed(0)),'zero limit');same(2,count(cyberdat_live_feed(100)),'upper bound twenty');
 echo "PASS live-feed-fresh: $n checks\n";
}finally{foreach(glob($dir.'/*')as $f){unlink($f);}foreach(glob($dir.'/.nvd-*')as $f){unlink($f);}rmdir($dir);}
