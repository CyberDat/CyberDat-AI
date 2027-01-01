<?php
/** The picture of a message: the cover as it is, below it a row of the backgrounds it can have, small and with their numbers (owner 01.01.2027). */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_TG_Picture {
 public const THUMBS=4;
 private const GAP=20,GROUND=[7,13,24],ACCENT=[127,224,216];
 private static function jpeg(GdImage $im): string {ob_start();$ok=imagejpeg($im,null,90);$data=(string)ob_get_clean();cdca_need($ok&&$data!=='','telegram_cover');return $data;}
 private static function load(string $path): GdImage {$im=@imagecreatefromstring((string)file_get_contents($path));cdca_need($im!==false,'telegram_cover');return $im;}
 /** @param list<string> $thumbs files of the backgrounds, fewer than two: the cover alone; $chosen: the place of the one on the cover */
 public static function cover(string $file,array $thumbs,int $chosen): string {
  $cover=self::load($file);if(count($thumbs)<2){return self::jpeg($cover);}$w=imagesx($cover);$h=imagesy($cover);$thumbs=array_slice($thumbs,0,self::THUMBS);
  // Always the size of a quarter, so that two backgrounds do not look more important than four.
  $tw=intdiv($w-self::GAP*(self::THUMBS+1),self::THUMBS);$th=intdiv($tw*9,16);$im=imagecreatetruecolor($w,$h+$th+2*self::GAP);imagefill($im,0,0,imagecolorallocate($im,...self::GROUND));imagecopy($im,$cover,0,0,0,0,$w,$h);
  $accent=imagecolorallocate($im,...self::ACCENT);$dark=imagecolorallocate($im,...self::GROUND);$white=imagecolorallocate($im,255,255,255);$font=dirname(__DIR__,2).'/resources/cover/SpaceGrotesk-Bold.ttf';$top=$h+self::GAP;
  foreach($thumbs as $i=>$path){
   $x=self::GAP+$i*($tw+self::GAP);$here=$i===$chosen;if($here){imagefilledrectangle($im,$x-8,$top-8,$x+$tw+7,$top+$th+7,$accent);}
   $small=self::load($path);imagecopyresampled($im,$small,$x,$top,0,0,$tw,$th,imagesx($small),imagesy($small));
   $r=34;$cx=$x+$r+14;$cy=$top+$r+14;imagefilledellipse($im,$cx,$cy,2*$r,2*$r,$here?$accent:$dark);$b=imagettfbbox(34,0,$font,(string)($i+1));cdca_need(is_array($b),'telegram_cover');
   imagettftext($im,34,0,(int)round($cx-($b[0]+$b[2])/2),(int)round($cy-($b[1]+$b[7])/2),$here?$dark:$white,$font,(string)($i+1));
  }
  return self::jpeg($im);
 }
 /** What stays of a picture Telegram does not delete any more: as flat as it takes one. */
 public static function strip(): string {$im=imagecreatetruecolor(800,48);imagefill($im,0,0,imagecolorallocate($im,...self::GROUND));return self::jpeg($im);}
}
