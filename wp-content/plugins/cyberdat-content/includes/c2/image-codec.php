<?php
/** Fixed CLI-only pixel codec, no WordPress/network/filesystem input. 128 MiB / external 5-second kill. */
if(PHP_SAPI!=='cli'||($argv[1]??'')!=='c2-pixels'||!in_array($argv[2]??'',['image/png','image/webp'],true)){exit(2);}
$limit=(int)($argv[3]??1572864);if(!in_array($limit,[1572864,2097152],true)){exit(2);}
$data=stream_get_contents(STDIN,$limit+1);if(strlen($data)>$limit){exit(3);}
set_error_handler(static function(){throw new RuntimeException('decode');});
try{
 $src=imagecreatefromstring($data);if(!$src||!in_array([imagesx($src),imagesy($src)],[[1600,900],[1200,630]],true)){exit(4);}
 $out=imagecreatetruecolor(imagesx($src),imagesy($src));imagefill($out,0,0,imagecolorallocate($out,255,255,255));imagecopy($out,$src,0,0,0,0,imagesx($src),imagesy($src));
 ob_start();$ok=$argv[2]==='image/png'?imagepng($out,null,9):imagewebp($out,null,IMG_WEBP_LOSSLESS);$bytes=ob_get_clean();if(!$ok||!is_string($bytes)||!$bytes||strlen($bytes)>$limit){exit(5);}fwrite(STDOUT,$bytes);exit(0);
}catch(Throwable $e){exit(6);}
