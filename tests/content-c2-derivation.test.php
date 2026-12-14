<?php
declare(strict_types=1);
define('ABSPATH','/isolated/');define('CDCA_C2_ISOLATED_TEST',true);
$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/';foreach(['error','json','unicode','schema','facts','snapshot','vendor','vendor-http','article-context','context31','article31','input31','image','story','editorial-data','story-input'] as $m){require_once $p.$m.'.php';}
$cases=json_decode(stream_get_contents(STDIN),false,128,JSON_THROW_ON_ERROR);$out=[];
foreach($cases as $c){try{$a=(array)($c->args??new stdClass());$v=match($c->kind){'mechanism'=>CDCA_C2_Story_Derivation::mechanism(...$a),'types'=>CDCA_C2_Story_Derivation::types(...$a),'product'=>CDCA_C2_Story_Derivation::product(...array_values($a)),'entities'=>CDCA_C2_Story_Derivation::entities(...$a),'scores'=>CDCA_C2_Story_Derivation::scores(...$a),'vector'=>CDCA_C2_Story_Derivation::vector(...$a),'omission'=>!$a['value']&&(bool)preg_match('~'.CDCA_C2_Story::data('derivation-policy')['omission_topics'][$a['key']].'~iu',$a['text']),default=>throw new RuntimeException('unknown')};}catch(Throwable $e){$v='ERROR:'.$e->getMessage();}$out[]=$v;}echo json_encode($out),"\n";
