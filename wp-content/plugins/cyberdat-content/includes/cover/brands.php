<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
/**
 * The brand logos of the package (tools/brand-logos): pictures in their original colours, the names a brand goes by, the colours of
 * simple-icons. Pinned files with hashes, no network. Whatever comes from here is a candidate; the owner approves it.
 */
final class CDCA_Logo_Brands {
 /** The lightest the left side of a cover can be (render.php: 96 % of 040B12 over a white photo), and the white of its headline. */
 public const GROUND='0E151B';public const WHITE='F1F6FC';public const MIN_CONTRAST=3.0;public const MIN_VISIBLE=.35;
 private const LEGAL='inc|incorporated|corp|corporation|co|company|ltd|limited|llc|llp|gmbh|ag|se|sa|srl|bv|oy|ab|plc|pty|kk';
 private static ?array $data=null;private static array $names=[];
 public static function root(): string {return dirname(__DIR__,2).'/resources/cover/brands';}
 public static function data(): array {
  if(self::$data===null){$d=json_decode(file_get_contents(self::root().'/brands.json'),true,16,JSON_THROW_ON_ERROR);CDCA_Cover_Policy::need(($d['version']??'')==='cyberdat-brands/1','BRAND_LOGOS_INTEGRITY');foreach($d['brands'] as $b){foreach($b['names'] as $n){self::$names[self::key($n)]=$b;}}self::$data=$d;}
  return self::$data;
 }
 /** "Fortinet, Inc." and "fortinet" are one name. A name that is nothing but a legal form stays as it is. */
 public static function key(string $name): string {
  static $memo=[];if(isset($memo[$name])){return $memo[$name];}$s=preg_replace('/^the\s+(?=\S)/u','',mb_strtolower(trim($name)));do{$was=$s;$s=preg_replace('/(?<=[\p{L}\p{N})!])[\s,]+(?:'.self::LEGAL.'|s\.a\.|k\.k\.?|b\.v\.)\.?$/u','',$s);}while($s!==$was);return $memo[$name]=CDCA_Logo_Seed::key($s);
 }
 public static function named(string $name): ?array {self::data();$k=self::key($name);return $k===''?null:(self::$names[$k]??null);}
 /** The brand of a vendor entry: its name decides, then its other names if they agree. */
 public static function of(array $vendor): ?array {
  $b=self::named($vendor['display_name']);if($b){return $b;}$found=[];foreach($vendor['aliases']??[] as $a){if($b=self::named($a)){$found[$b['id']]=$b;}}return count($found)===1?reset($found):null;
 }
 /** The owner does not want the logo of this brand: no set proposes it and no cover shows it. */
 public static function unwanted(array $vendor): bool {return (self::of($vendor)['package']??'')==='none';}
 /** The package or simple-icons has the logo of this brand. */
 public static function has(array $vendor): bool {$b=self::of($vendor);return $b!==null&&$b['package']!=='none';}
 private static function light(int $r,int $g,int $b): float {$c=static fn(int $v)=>$v/255<=.04045?$v/255/12.92:(($v/255+.055)/1.055)**2.4;return .2126*$c($r)+.7152*$c($g)+.0722*$c($b);}
 private static function contrast(int $r,int $g,int $b): float {static $ground=null;$ground??=self::light(...array_map('hexdec',str_split(self::GROUND,2)));$a=self::light($r,$g,$b);return (max($a,$ground)+.05)/(min($a,$ground)+.05);}
 /** The colour a one-colour mark is drawn in: that of the brand, or white where the brand's cannot be seen on a cover. */
 public static function ink(string $hex): string {CDCA_Cover_Policy::need(preg_match('/^[0-9A-F]{6}$/D',$hex)===1,'BRAND_LOGOS_INTEGRITY');return self::contrast(...array_map('hexdec',str_split($hex,2)))>=self::MIN_CONTRAST?$hex:self::WHITE;}
 public static function hex(string $slug): string {return self::data()['simple_icons_hex'][$slug]??'000000';}
 /** How much of a picture can be seen on a cover, 0 to 1. */
 public static function visible(string $file): float {
  $im=imagecreatefrompng($file);CDCA_Cover_Policy::need($im!==false,'LOGO_DECODE');$ink=0;$seen=0;$memo=[];$w=imagesx($im);$h=imagesy($im);$step=max(1,intdiv(min($w,$h),96));if(!imageistruecolor($im)){imagepalettetotruecolor($im);}
  for($y=0;$y<$h;$y+=$step){for($x=0;$x<$w;$x+=$step){$c=imagecolorat($im,$x,$y);if(($c>>24)>63){continue;}++$ink;$rgb=$c&0xFFFFFF;$seen+=$memo[$rgb]??=self::contrast(($c>>16)&255,($c>>8)&255,$c&255)>=self::MIN_CONTRAST?1:0;}}
  imagedestroy($im);return $ink?$seen/$ink:0.0;
 }
 private static function url(array $b): string {$p=self::data()['packages'][$b['package']];return 'https://www.npmjs.com/package/'.$p['name'].'/v/'.$p['version'].'#'.ltrim(strstr($b['path'],'#')?:$b['path'],'#');}
 private static function proof(array $b): array {$p=self::data()['packages'][$b['package']];return ['brand'=>$b['id'],'package'=>$p['name'],'version'=>$p['version'],'package_sha256'=>$p['sha256'],'path'=>$b['path'],'source_sha256'=>$b['source_sha256'],'png_sha256'=>$b['png_sha256'],'tone'=>$b['tone'],'library_license'=>$p['license'].' for the drawing; the brand keeps its rights'];}
 /** The logo for a vendor, in the owner's order: the coloured original, then the mark of simple-icons in the colour of the brand. */
 public static function image(array $vendor): ?array {
  $b=self::of($vendor);if($b!==null&&$b['package']==='none'){return null;}if($b===null||$b['package']==='simple'){return cdca_simple_icons()->image($vendor);}
  $file=self::root().'/png/'.$b['id'].'.png';CDCA_Cover_Policy::need(is_file($file)&&!is_link($file)&&filesize($file)<=262144&&hash_equals($b['png_sha256'],hash_file('sha256',$file)),'BRAND_LOGOS_INTEGRITY');
  $image=CDCA_Logo_Image::clean(file_get_contents($file),'image/png');$image['source_url']=self::url($b);$image['origin']='brand_library';$image['provenance']=self::proof($b);return $image;
 }
 public static function verify(array $vendor,array $item): bool {$b=self::of($vendor);return $b!==null&&isset($b['path'])&&($item['source_url']??'')===self::url($b)&&($item['provenance']??null)==self::proof($b);}
}
