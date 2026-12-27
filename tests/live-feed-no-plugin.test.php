<?php
define('ABSPATH',__DIR__);
$projection=['feed'=>[['source'=>'nvd','id'=>'CVE-2026-1234','title'=>'CVE-2026-1234','severity'=>'High','published'=>'2026-12-27 10:00:00','url'=>'https://example.org/1','summary'=>'Example Router allows attackers to read files.']],'chart_series'=>[],'generated_at'=>strtotime('2026-12-27 11:00:00 UTC')];
function cyberdat_research_dashboard(){return $GLOBALS['projection'];}
require __DIR__.'/lib/theme-stubs.php';
if(cyberdat_live_feed_refresh_nvd()!=='unavailable'||count(cyberdat_live_feed())!==1){throw new RuntimeException('No analytics plugin fallback');}
echo "PASS live-feed: no plugin, no heavy call, projection fallback\n";
