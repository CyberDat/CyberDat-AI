<?php
define('ABSPATH','/isolated/');define('CDCA_C2_ISOLATED_TEST',true);
$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2';foreach(['error','json','unicode','schema','facts','scope','group-facts'] as $name){require_once "$p/$name.php";}
$schema=CDCA_C2_Schema::group();while($line=fgets(STDIN)){try{$x=json_decode($line,false,512,JSON_THROW_ON_ERROR);$out=CDCA_C2_Group_Facts::extend($x);$schema->validate('brief.schema.json',$out->brief);CDCA_C2_Group_Facts::validate($out);echo CDCA_C2_JSON::canonical($out),"\n";}catch(Throwable $e){echo json_encode(['error'=>$e->getMessage()]),"\n";}}
