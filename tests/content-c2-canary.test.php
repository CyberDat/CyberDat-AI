<?php
declare(strict_types=1);define('ABSPATH','/isolated/');define('ARRAY_A','ARRAY_A');define('CDCA_C2_ISOLATED_TEST',true);
require __DIR__.'/lib/content-c2-isolated-db.php';$p=__DIR__.'/../wp-content/plugins/cyberdat-content';foreach(['contracts','evidence','store'] as $m){require_once $p.'/includes/'.$m.'.php';}function cdca_job_brief($j){return json_decode($j['brief'],true);}
foreach(['error','json','unicode','schema','facts','config','snapshot','enrichment','input','input31','article31','result','store','api','image','canary'] as $m){require_once $p.'/includes/c2/'.$m.'.php';}
$c=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/example.explained-cycle.json'));$config=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'fixture','lease_secret'=>str_repeat('0',64),'models'=>json_decode(json_encode($c->claim_response->job->input->generation->allowed_models),true)]);$db=new C2_Test_DB();$db->prefix='c2fixture_';
$a=CDCA_C2_Canary::run($db,$config);$b=CDCA_C2_Canary::run($db,$config);if($a['status']!=='PASS'||$b['status']!=='PASS'){throw new RuntimeException('canary failed');}
foreach(CDCA_C2_Canary::TABLES as $t){if((int)$db->get_var('SELECT COUNT(*) FROM c2fixture_cdca_canary_'.$t)!==0){throw new RuntimeException('canary accumulation');}}
echo json_encode(['status'=>'PASS','cycles'=>2,'steps_each'=>count($a['path']),'empty_after_each'=>true,'publication'=>false]),"\n";
