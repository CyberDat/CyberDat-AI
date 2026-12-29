<?php
/** The sources of AI News and the numbers of its policy: two files of resources/ainews, nothing of them in the code. */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_AI_Sources {
 private static function file(string $name): array {static $d=[];return $d[$name]??=json_decode(file_get_contents(dirname(__DIR__,2).'/resources/ainews/'.$name.'.json'),true,16,JSON_THROW_ON_ERROR);}
 public static function policy(string $key): mixed {$p=self::file('policy');cdca_need(array_key_exists($key,$p),'ai_policy');return $p[$key];}
 /** @return array<string,array> id => source, with its defaults */
 public static function all(): array {
  static $out=null;if($out!==null){return $out;}$out=[];
  foreach(self::file('sources')['sources'] as $s){$out[$s['id']]=$s+['role'=>'main','text'=>'page','ai_only'=>false,'partner'=>false,'authors'=>false,'only'=>'','follow'=>'','versions'=>'','seconds'=>3600*self::file('sources')['every_hours'][$s['group']]];}
  return $out;
 }
 public static function get(string $id): array {$s=self::all()[$id]??null;cdca_need($s!==null,'ai_source');return $s;}
 /** Who speaks: on a site where others publish too, the account the address names. */
 public static function publisher(array $s,string $url): string {
  if(!empty($s['authors'])){foreach($s['prefix'] as $p){if(str_starts_with($url,$p)&&preg_match('~^([\w.-]{2,60})/[^/]~',substr($url,strlen($p)),$m)){return $m[1].' on '.$s['publisher'];}}}return $s['publisher'];
 }
 /** Everything one source may be asked for: its list, its articles, the pages of the catalogue its articles lead to. */
 public static function hosts(array $sources): array {
  $out=[];foreach($sources as $s){$pages=$s['text']==='page'&&$s['kind']!=='github'?$s['prefix']:[];foreach(array_merge([$s['url'],$s['follow']],$pages) as $u){$h=(string)parse_url($u,PHP_URL_HOST);if($h!==''){$out[$h]=true;}}}
  return array_keys($out);
 }
 public static function allows(string $url,array $s): bool {
  if($url===$s['url']){return true;}if(preg_match('~[?#%\\\\]|/\.\.?(?:/|$)~',$url)){return false;}
  foreach(array_filter(array_merge($s['prefix'],[$s['follow']])) as $p){if(str_starts_with($url,$p)&&$url!==$p){return true;}}return false;
 }
}
