<?php
/** Fixed CLI-only pixel codec, no WordPress/network/filesystem input. 128 MiB / external 5-second kill. */
if(PHP_SAPI!=='cli'||($argv[1]??'')!=='c2-pixels'||!in_array($argv[2]??'',['image/png','image/webp'],true)){exit(2);}
try{$policy=json_decode(file_get_contents(dirname(__DIR__,2).'/resources/c2/v31/runtime-policy.json'),true,32,JSON_THROW_ON_ERROR);}catch(Throwable $e){exit(2);}
$limit=(int)($argv[3]??0);if(!in_array($limit,array_column($policy['illustrations_policies'],'max_file_bytes'),true)){exit(2);}
$data=stream_get_contents(STDIN,$limit+1);if(strlen($data)>$limit){exit(3);}
set_error_handler(static function(){throw new RuntimeException('decode');});
try{
 $src=imagecreatefromstring($data);if(!$src||!in_array([imagesx($src),imagesy($src)],array_map(static fn($v)=>[$v['width'],$v['height']],$policy['renditions']),true)){exit(4);}
 $out=imagecreatetruecolor(imagesx($src),imagesy($src));imagefill($out,0,0,imagecolorallocate($out,255,255,255));imagecopy($out,$src,0,0,0,0,imagesx($src),imagesy($src));
 ob_start();$ok=$argv[2]==='image/png'?imagepng($out,null,9):imagewebp($out,null,IMG_WEBP_LOSSLESS);$bytes=ob_get_clean();if(!$ok||!is_string($bytes)||!$bytes||strlen($bytes)>$limit){exit(5);}fwrite(STDOUT,$bytes);exit(0);
}catch(Throwable $e){exit(6);}
