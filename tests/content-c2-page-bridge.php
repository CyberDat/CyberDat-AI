<?php
/** JSON lines in, JSON lines out: the PHP side of document 8 for the comparison with v2.5/page_reference.py. */
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('CDCA_C2_ISOLATED_TEST',true);$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/';foreach(['error','json','unicode','page'] as $f){require $p.$f.'.php';}
while(($line=fgets(STDIN))!==false){
 $v=json_decode($line,true,64,JSON_THROW_ON_ERROR);$o=json_decode($line,false,64,JSON_THROW_ON_ERROR);
 if(isset($v['snapshot'])){$text=CDCA_C2_Page::source($v['snapshot']);echo json_encode(['sha256'=>hash('sha256',$text),'found'=>CDCA_C2_Page::check($v['document'],$text)],JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES),"\n";continue;}
 if(isset($v['source'])){echo json_encode(CDCA_C2_Page::check($v['document'],$v['source']),JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES),"\n";continue;}
 try{if(isset($o->provenance)){CDCA_C2_Page::provenance($o->provenance,$o->generation,(int)$o->now);}else{CDCA_C2_Page::document($o->document,$o->input);}echo json_encode('PASS'),"\n";}catch(CDCA_C2_Error $e){echo json_encode($e->getMessage()),"\n";}
}
