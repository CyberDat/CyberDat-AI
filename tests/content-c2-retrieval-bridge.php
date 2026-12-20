<?php
declare(strict_types=1);define('ABSPATH','/isolated-c2-retrieval/');require __DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/http-codec.php';
while(($line=fgets(STDIN))!==false){echo json_encode(CDCA_C2_HTTP_Codec::vector(json_decode($line,true,512,JSON_THROW_ON_ERROR)),JSON_THROW_ON_ERROR),"\n";}
