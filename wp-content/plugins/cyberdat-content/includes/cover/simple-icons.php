<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
/** Pinned, read-only local package. Never fetches third-party URLs during a lookup. */
final class CDCA_Simple_Icons {
 private array $index;private array $names=[];
 public function __construct(private string $root){
  $lock=self::lock();$test=defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli';
  CDCA_Cover_Policy::need(($test||$root==='/var/lib/cyberdat-staging/content-c2/simple-icons-'.$lock['version'])&&!is_link($root)&&realpath($root)===$root,'SIMPLE_ICONS_UNAVAILABLE');$file=$root.'/index.json';CDCA_Cover_Policy::need(is_file($file)&&!is_link($file)&&filesize($file)<5000000&&hash_equals($lock['index_sha256'],hash_file('sha256',$file)),'SIMPLE_ICONS_INTEGRITY');$this->index=json_decode(file_get_contents($file),true,32,JSON_THROW_ON_ERROR)['icons'];foreach($this->index as $icon){foreach(array_merge([$icon['title']],$icon['aliases']['aka']??[]) as $label){$this->names[CDCA_Logo_Seed::key($label)][$icon['slug']]=$icon;}}
 }
 public static function lock(): array {if(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli'&&isset($GLOBALS['cdca_test_simple_icons_lock'])){return $GLOBALS['cdca_test_simple_icons_lock'];}static $v;return $v??=json_decode(file_get_contents(dirname(__DIR__,2).'/resources/cover/simple-icons-lock.json'),true,16,JSON_THROW_ON_ERROR);}
 public function match(array $vendor): ?array {
  if(CDCA_Logo_Brands::unwanted($vendor)){return null;}
  $names=array_map([CDCA_Logo_Seed::class,'key'],array_merge([$vendor['display_name']],$vendor['aliases']??[]));$matches=[];
  foreach($names as $key){foreach($this->names[$key]??[] as $slug=>$icon){$matches[$slug]=$icon;}}if(count($matches)===1){return array_values($matches)[0];}
  $brand=CDCA_Logo_Brands::of($vendor);if($brand&&$brand['package']==='simple'){foreach($this->index as $icon){if($icon['slug']===$brand['icon']){return $icon;}}}return null;
 }
 public static function url(string $slug): string {CDCA_Cover_Policy::need(preg_match('/^[a-z0-9_-]{1,100}$/D',$slug)===1,'SIMPLE_ICONS_INTEGRITY');return 'https://github.com/simple-icons/simple-icons/blob/'.self::lock()['version'].'/icons/'.$slug.'.svg';}
 public function image(array $vendor): ?array {
  $icon=$this->match($vendor);if($icon===null){return null;}$slug=$icon['slug'];self::url($slug);$file=$this->root.'/icons/'.$slug.'.svg';CDCA_Cover_Policy::need(is_file($file)&&!is_link($file)&&realpath($file)===$file&&filesize($file)<=524288&&hash_equals($icon['sha256'],hash_file('sha256',$file)),'SIMPLE_ICONS_INTEGRITY');
  // The drawings hold no colour of their own: the brand's goes to the root element, then the file passes the same check as any other.
  $color=CDCA_Logo_Brands::ink(CDCA_Logo_Brands::hex($slug));$svg=preg_replace('/^<svg /','<svg fill="#'.$color.'" ',file_get_contents($file),1,$n);CDCA_Cover_Policy::need($n===1,'SIMPLE_ICONS_INTEGRITY');$image=CDCA_Logo_Image::clean($svg,'image/svg+xml',null,true);$image['source_url']=self::url($slug);$image['origin']='simple_icons';$image['provenance']=['version'=>self::lock()['version'],'package_sha256'=>self::lock()['sha256'],'slug'=>$slug,'svg_sha256'=>$icon['sha256'],'color'=>$color,'official_source'=>$icon['source'],'guidelines'=>$icon['guidelines']??null,'icon_license'=>$icon['license']??null,'library_license'=>'CC0-1.0; individual brand rights/licenses may differ'];return $image;
 }
 public function verify(array $vendor,array $candidate): bool {
  $icon=$this->match($vendor);if(!$icon){return false;}$p=$candidate['provenance']??[];return ($candidate['source_url']??'')===self::url($icon['slug'])&&($p['slug']??'')===$icon['slug']&&($p['version']??'')===self::lock()['version']&&($p['package_sha256']??'')===self::lock()['sha256']&&($p['svg_sha256']??'')===$icon['sha256']&&($p['official_source']??'')===$icon['source']&&($p['icon_license']??null)===($icon['license']??null)&&(!isset($p['color'])||$p['color']===CDCA_Logo_Brands::ink(CDCA_Logo_Brands::hex($icon['slug'])));
 }
}
function cdca_simple_icons(): CDCA_Simple_Icons {if(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli'&&isset($GLOBALS['cdca_test_simple_icons_root'])){return new CDCA_Simple_Icons($GLOBALS['cdca_test_simple_icons_root']);}static $runtime;return $runtime??=new CDCA_Simple_Icons('/var/lib/cyberdat-staging/content-c2/simple-icons-'.CDCA_Simple_Icons::lock()['version']);}
