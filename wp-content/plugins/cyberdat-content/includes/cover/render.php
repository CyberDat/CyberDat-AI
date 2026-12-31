<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/panels.php';
require_once __DIR__.'/glass.php';
/** Measured, deterministic composition. Never clip a claim, shrink chips below the readable social floor, or invent text. */
final class CDCA_Cover_Render {
 private static function color($im,string $hex,int $alpha=0): int {$hex=ltrim($hex,'#');return imagecolorallocatealpha($im,hexdec(substr($hex,0,2)),hexdec(substr($hex,2,2)),hexdec(substr($hex,4,2)),$alpha);}
 private static function font(bool $bold): string {return dirname(__DIR__,2).'/resources/cover/SpaceGrotesk-'.($bold?'Bold':'Regular').'.ttf';}
 private static function metrics(string $s,float $size,bool $bold=true): array {$b=imagettfbbox($size,0,self::font($bold),$s);CDCA_Cover_Policy::need(is_array($b),'COVER_FONT_UNAVAILABLE');return ['width'=>max($b[0],$b[2],$b[4],$b[6])-min($b[0],$b[2],$b[4],$b[6]),'height'=>max($b[1],$b[3],$b[5],$b[7])-min($b[1],$b[3],$b[5],$b[7]),'ascent'=>-min($b[1],$b[3],$b[5],$b[7])];}
 private static function lines(string $text,float $size,float $width,bool $bold): array {$out=[];$line='';foreach(preg_split('/\s+/u',$text) as $word){$next=$line===''?$word:$line.' '.$word;if(self::metrics($next,$size,$bold)['width']>$width&&$line!==''){$out[]=$line;$line=$word;}else{$line=$next;}}if($line!==''){$out[]=$line;}return $out;}
 private static function text($im,string $s,float $size,int $x,int $top,string $hex,bool $bold): void {$m=self::metrics($s,$size,$bold);CDCA_Cover_Policy::need(imagettftext($im,$size,0,$x,$top+$m['ascent'],self::color($im,$hex),self::font($bold),$s)!==false,'COVER_FONT_UNAVAILABLE');}
 private static function logoBox(string $path,int $maxW,int $maxH): array {$i=@getimagesize($path);CDCA_Cover_Policy::need($i&&$i['mime']==='image/png'&&$i[0]<=2048&&$i[1]<=2048,'LOGO_MIME');$scale=min($maxW/$i[0],$maxH/$i[1],1);return ['width'=>(int)round($i[0]*$scale),'height'=>(int)round($i[1]*$scale)];}
 private static function logo($im,string $path,array $box): void {$src=imagecreatefromstring(file_get_contents($path));imagecopyresampled($im,$src,$box['x'],$box['y'],0,0,$box['width'],$box['height'],imagesx($src),imagesy($src));imagedestroy($src);}
 /** All fixed releases, or none of them: a list with no room on one of the two pictures gives way to "See the table", as beside the text, on both. */
 public static function layout(array $facts,string $line,int $w,int $h,?string $vendorLogo=null): array {
  // A name too long to stand beside the logo goes before it: then both pictures are made without the logo, as if there were none.
  if($vendorLogo!==null){try{$fit=self::fit($facts,$line,$w,$h,$vendorLogo);$w===1200?self::fit($facts,$line,1600,900,$vendorLogo):self::fit($facts,$line,1200,630,$vendorLogo);return $fit;}catch(RuntimeException $e){if(!in_array($e->getMessage(),['COVER_LAYOUT_REQUIRES_EDIT','COVER_CHIP_OVERFLOW'],true)){throw $e;}}}
  return self::fit($facts,$line,$w,$h,null);
 }
 private static function fit(array $facts,string $line,int $w,int $h,?string $vendorLogo): array {
  $crowded=['COVER_LAYOUT_REQUIRES_EDIT','COVER_CHIP_OVERFLOW'];$many=(bool)array_filter($facts['chips'],static fn($c)=>$c['kind']==='fix'&&count($c['versions']??[])>1);if(!$many){return self::place($facts,$line,$w,$h,$vendorLogo);}
  try{$other=$w===1200?[1600,900]:[1200,630];$fit=self::place($facts,$line,$w,$h,$vendorLogo);self::place($facts,$line,$other[0],$other[1],$vendorLogo);return $fit;}catch(RuntimeException $e){if(!in_array($e->getMessage(),$crowded,true)){throw $e;}}
  $facts['chips']=array_map(static fn($c)=>$c['kind']==='fix'?['text'=>'FIX: SEE THE TABLE','versions'=>[]]+$c:$c,$facts['chips']);return self::place($facts,$line,$w,$h,$vendorLogo);
 }
 private static function place(array $facts,string $line,int $w,int $h,?string $vendorLogo): array {
  CDCA_Cover_Policy::line($line);CDCA_Cover_Policy::need(in_array([$w,$h],[[1600,900],[1200,630]],true),'COVER_BACKGROUND');$scale=$w/1600;$x=(int)round(72*$scale);$maxW=(int)round(920*$scale);$social=$w===1200;
  $subSize=$social?26.0:26*$scale;$subLines=self::lines($line,$subSize,$maxW,false);CDCA_Cover_Policy::need(count($subLines)<=2&&!array_filter($subLines,static fn($s)=>self::metrics($s,$subSize,false)['width']>$maxW),'COVER_LINE_REQUIRES_EDIT');$subH=(int)ceil($subSize*1.5);
  // Hero is exactly 1.5x the previous 13pt; social also has a native 30pt floor for the 400px preview.
  $chipSize=max(19.5*$scale,$social?30:0);$chipH=(int)ceil($chipSize*1.8);$pad=(int)ceil(14*$scale);$gap=(int)ceil(12*$scale);$chips=[];$cx=0;$cy=0;
  foreach($facts['chips'] as $chip){$parts=[$chip['text']];if(self::metrics($chip['text'],$chipSize)['width']+2*$pad>$maxW&&$chip['kind']==='fix'&&!empty($chip['versions'])){$parts=[];$text='FIX: ';foreach($chip['versions'] as $v){$next=$text==='FIX: '?$text.$v:$text.' · '.$v;if(self::metrics($next,$chipSize)['width']+2*$pad>$maxW&&$text!=='FIX: '){$parts[]=$text;$text='FIX: '.$v;}else{$text=$next;}}$parts[]=$text;}
   foreach($parts as $text){$width=(int)ceil(self::metrics($text,$chipSize)['width'])+2*$pad;CDCA_Cover_Policy::need($width<=$maxW,'COVER_CHIP_OVERFLOW');if($cx+$width>$maxW){$cx=0;$cy+=$chipH+$gap;}$chips[]=['kind'=>$chip['kind'],'text'=>$text,'x'=>$x+$cx,'y'=>$cy,'width'=>$width,'height'=>$chipH];$cx+=$width+$gap;}
  }$chipsH=$chips?$cy+$chipH:0;$rubricSize=18*$scale;$rubricH=(int)ceil($rubricSize*1.5);$gapA=(int)round(34*$scale);$gapB=(int)round(28*$scale);$gapC=(int)round(28*$scale);$footerTop=(int)round($h*.86);$bottom=$footerTop-(int)round(24*$scale);$topMin=(int)round($h*.10);$titleSize=61*$scale;$ok=false;
  do{$titleH=(int)ceil($titleSize*1.5);$vendor=$vendorLogo?self::logoBox($vendorLogo,(int)round($titleH*1.6),$titleH):null;$reserve=$vendor?$vendor['width']+(int)round(26*$scale):0;$titleX=$x+$reserve;$titleW=$maxW-$reserve;$titleLines=self::lines(CDCA_Cover_Policy::title($facts),$titleSize,$titleW,true);$height=$rubricH+$gapA+count($titleLines)*$titleH+$gapB+count($subLines)*$subH+($chips?$gapC+$chipsH:0);$overflow=count($titleLines)>3||array_filter($titleLines,static fn($s)=>self::metrics($s,$titleSize)['width']>$titleW);if(!$overflow&&$height<=$bottom-$topMin){$ok=true;break;}$titleSize-=2*$scale;}while($titleSize>=40*$scale);
  CDCA_Cover_Policy::need($ok,'COVER_LAYOUT_REQUIRES_EDIT');$top=(int)round(max($topMin,min($h*.55-$height/2,$bottom-$height)));$titleY=$top+$rubricH+$gapA;$subY=$titleY+count($titleLines)*$titleH+$gapB;$chipY=$subY+count($subLines)*$subH+$gapC;
  if($vendor){$vendor+=['x'=>$x,'y'=>$titleY+(int)(($titleH-$vendor['height'])/2)];}foreach($chips as &$chip){$chip['y']+=$chipY;}unset($chip);
  $brand=self::logoBox(dirname(__DIR__,2).'/resources/cover/cyberdat-3b.png',(int)(200*$scale),(int)(64*$scale));$brand+=['x'=>$x,'y'=>$footerTop];
  return ['template'=>'plain','revision'=>CDCA_Cover_Policy::REVISION,'text_block'=>['x'=>$x,'y'=>$top,'width'=>$maxW,'height'=>$height],'rubric'=>['x'=>$x+(int)(24*$scale),'y'=>$top,'size'=>$rubricSize,'height'=>$rubricH],'accent'=>['x'=>$x,'y'=>$top,'width'=>max(1,(int)(7*$scale)),'height'=>$rubricH],'title'=>['x'=>$titleX,'y'=>$titleY,'width'=>$titleW,'size'=>$titleSize,'line_height'=>$titleH,'lines'=>$titleLines],'event'=>['x'=>$x,'y'=>$subY,'size'=>$subSize,'line_height'=>$subH,'lines'=>$subLines],'chip_size'=>$chipSize,'chip_cap_height_at_400'=>self::metrics('ACTIVELY EXPLOITED',$chipSize)['height']*400/$w,'chip_padding'=>$pad,'chips'=>$chips,'vendor_logo'=>$vendor,'cyberdat_logo'=>$brand,'footer_logos'=>['CyberDat']];
 }
 public static function template(array $facts,string $line,string $style,?string $logo,string $choice='auto'): string {
  $resolved=CDCA_Cover_Panels::resolve($facts,$choice);if($resolved==='glass'){try{foreach([[1600,900],[1200,630]] as [$w,$h]){CDCA_Cover_Glass::layout($facts,$line,$w,$h,$style,$logo);}}catch(RuntimeException $e){if(!in_array($e->getMessage(),['COVER_PANEL_TEXT_TOO_LONG','COVER_LAYOUT_REQUIRES_EDIT','COVER_GLASS_FACTS_REQUIRED'],true)){throw $e;}if($choice!=='auto'){throw $e;}return 'plain';}}return $resolved;
 }
 public static function compose(string $background,array $facts,string $line,string $style,?string $vendorLogo=null,string $template='auto'): array {
  $resolved=self::template($facts,$line,$style,$vendorLogo,$template);
  CDCA_Cover_Policy::need(in_array($style,['cyber','ai_news'],true),'COVER_STYLE');
  $name=CDCA_Cover_Policy::title($facts);CDCA_Cover_Policy::need(mb_strlen($name)>0&&mb_strlen($name)<=180&&!preg_match('/[\p{C}<>]/u',$name),'COVER_PRODUCT');
  if($resolved==='glass'){return CDCA_Cover_Glass::compose($background,$facts,$line,$style,$vendorLogo);}
  CDCA_Cover_Policy::need(in_array($style,['cyber','ai_news'],true),'COVER_STYLE');$name=CDCA_Cover_Policy::title($facts);CDCA_Cover_Policy::need(mb_strlen($name)>0&&mb_strlen($name)<=180&&!preg_match('/[\p{C}<>]/u',$name),'COVER_PRODUCT');$b=file_get_contents($background);$info=@getimagesizefromstring($b);CDCA_Cover_Policy::need($info&&in_array([$info[0],$info[1]],[[1600,900],[1200,630]],true)&&strlen($b)<=2097152,'COVER_BACKGROUND');$w=$info[0];$h=$info[1];$l=self::layout($facts,$line,$w,$h,$vendorLogo);$im=imagecreatefromstring($b);CDCA_Cover_Policy::need($im!==false,'COVER_DECODE');$accent=$style==='ai_news'?'B49CFF':'7FE0D8';imagealphablending($im,true);
  for($px=0;$px<$w;$px++){$q=$px/$w;$opacity=$q<.36?.96:($q>.90?.02:.96*pow(1-($q-.36)/.54,1.15));imageline($im,$px,0,$px,$h,self::color($im,'040B12',(int)round(127*(1-$opacity))));}
  $a=$l['accent'];imagefilledrectangle($im,$a['x'],$a['y'],$a['x']+$a['width']-1,$a['y']+$a['height']-1,self::color($im,$accent));$r=$l['rubric'];self::text($im,$style==='ai_news'?'AI NEWS':'CYBERSECURITY NEWS',$r['size'],$r['x'],$r['y'],$accent,true);
  $t=$l['title'];foreach($t['lines'] as $i=>$text){$height=self::metrics($text,$t['size'])['height'];self::text($im,$text,$t['size'],$t['x'],$t['y']+$i*$t['line_height']+(int)(($t['line_height']-$height)/2),'F1F6FC',true);}if($vendorLogo&&$l['vendor_logo']){self::logo($im,$vendorLogo,$l['vendor_logo']);}
  $s=$l['event'];foreach($s['lines'] as $i=>$text){self::text($im,$text,$s['size'],$s['x'],$s['y']+$i*$s['line_height'],'D6E4EF',false);}
  foreach($l['chips'] as $chip){$kev=in_array($chip['kind'],['kev','zero_day'],true);imagefilledrectangle($im,$chip['x'],$chip['y'],$chip['x']+$chip['width']-1,$chip['y']+$chip['height']-1,self::color($im,$kev?'FC715F':'173241'));$height=self::metrics($chip['text'],$l['chip_size'])['height'];self::text($im,$chip['text'],$l['chip_size'],$chip['x']+$l['chip_padding'],$chip['y']+(int)(($chip['height']-$height)/2),$kev?'081018':'DDF7F1',true);}
  self::logo($im,dirname(__DIR__,2).'/resources/cover/cyberdat-3b.png',$l['cyberdat_logo']);ob_start();$ok=imagewebp($im,null,IMG_WEBP_LOSSLESS);$out=ob_get_clean();imagedestroy($im);CDCA_Cover_Policy::need($ok&&$out!==''&&strlen($out)<=8388608,'COVER_ENCODE');return ['bytes'=>$out,'sha256'=>hash('sha256',$out),'mime'=>'image/webp','width'=>$w,'height'=>$h,'metadata_removed'=>true,'layout'=>$l];
 }
}
