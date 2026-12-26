<?php
/** JSON lines {input, document} in, [code, field] out: the PHP checks of c2-investigation/2 for the comparison with the Python reference. */
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('CDCA_C2_ISOLATED_TEST',true);$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/';foreach(['error','json','unicode'] as $f){require $p.$f.'.php';}require $p.'investigation.php';
while(($line=fgets(STDIN))!==false){$v=json_decode($line,false,64,JSON_THROW_ON_ERROR);if(isset($v->dates)){echo json_encode(CDCA_C2_Investigation::dates($v->dates,$v->published)),"\n";continue;}
 if(isset($v->moments)){echo json_encode(CDCA_C2_Investigation::moments($v->moments,$v->published)),"\n";continue;}
 if(isset($v->text)){$g=array_map(static function($x){$k=array_map('strval',array_keys($x));sort($k);return $k;},CDCA_C2_Investigation::groups($v->text));echo json_encode([$g,CDCA_C2_Investigation::attackCode($v->text,array_fill_keys($v->who,true)),CDCA_C2_Investigation_Source::pitch($v->text,(array)$v->publisher),CDCA_C2_Investigation::advises('',$v->text)]),"\n";continue;}
 try{CDCA_C2_Investigation::document($v->document,$v->input);echo json_encode(['PASS',null]),"\n";}catch(CDCA_C2_Error $e){echo json_encode([$e->getMessage(),$e->field]),"\n";}}
