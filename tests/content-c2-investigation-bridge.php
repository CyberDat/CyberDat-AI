<?php
/** JSON lines {input, document} in, [code, field] out: the PHP checks of c2-investigation/1 for the comparison with the Python reference. */
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('CDCA_C2_ISOLATED_TEST',true);$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/';foreach(['error','json','unicode'] as $f){require $p.$f.'.php';}require $p.'investigation.php';
while(($line=fgets(STDIN))!==false){$v=json_decode($line,false,64,JSON_THROW_ON_ERROR);if(isset($v->dates)){echo json_encode(CDCA_C2_Investigation::dates($v->dates,$v->published)),"\n";continue;}
 try{CDCA_C2_Investigation::document($v->document,$v->input);echo json_encode(['PASS',null]),"\n";}catch(CDCA_C2_Error $e){echo json_encode([$e->getMessage(),$e->field]),"\n";}}
