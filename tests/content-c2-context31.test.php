<?php
declare(strict_types=1);
define('ABSPATH','/isolated/');define('CDCA_C2_ISOLATED_TEST',true);
$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/';foreach(['error','json','unicode','schema','facts','snapshot','vendor','context31'] as $m){require_once $p.$m.'.php';}$schema=CDCA_C2_Schema::article31();$facts=new CDCA_C2_Facts($schema->caps());$results=[];
foreach(CDCA_C2_Context31::registry()['records'] as $record){$s=CDCA_C2_JSON::object(['sources'=>[],'fact_ledger'=>[],'scope'=>['target'=>['product'=>$record['reviewed_target_aliases'][0]]],'topic'=>['product'=>$record['reviewed_target_aliases'][0]],'context_release_id'=>CDCA_C2_Context31::RELEASE,'context_release_sha256'=>CDCA_C2_Context31::MANIFEST_SHA256,'article_support'=>['context_key'=>$record['key']]]);CDCA_C2_Context31::append($s,$record['key'],$facts);CDCA_C2_Context31::validate($s);$results[$record['key']]=['append'=>'PASS','pid'=>'PASS','integrity'=>'PASS','facts'=>count($s->fact_ledger)];}
echo json_encode(['pass'=>count($results),'total'=>count($results),'records'=>$results],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES),"\n";
