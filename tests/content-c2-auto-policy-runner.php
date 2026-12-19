<?php
define('ABSPATH','/isolated/');require __DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/auto-policy.php';
while(($line=fgets(STDIN))!==false){$v=json_decode($line,true,32,JSON_THROW_ON_ERROR);echo json_encode(isset($v['kind'])&&$v['kind']==='scores'?CDCA_C2_Auto_Policy::explicitScores($v['input']):(isset($v['kind'])&&$v['kind']==='blueprint'?CDCA_C2_Auto_Policy::blueprint(...$v['input']):CDCA_C2_Auto_Policy::assess($v)),JSON_THROW_ON_ERROR),"\n";}
