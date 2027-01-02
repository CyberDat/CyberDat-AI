<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Private owner data, never a worker endpoint or a PHP include. One atomic data + audit journal. */
final class CDCA_C2_Editorial_Data {
 public static function root(): string {return defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST?($GLOBALS['cdca_story_data_root']??'/nonexistent-isolated-editorial'):'/var/lib/cyberdat-staging/content-c2/editorial';}
 public static function read(): array {
  $root=self::root();$file=$root.'/policy.json';if(!file_exists($file)){return ['revision'=>0,'terms'=>[],'source_ids'=>[],'audit'=>[]];}
  CDCA_C2_Error::need(realpath($root)===$root&&!is_link($root)&&(fileperms($root)&0077)===0&&!is_link($file)&&(fileperms($file)&0077)===0&&filesize($file)<=1048576,'CAPACITY_UNAVAILABLE');
  $v=json_decode(file_get_contents($file),true,32,JSON_THROW_ON_ERROR);CDCA_C2_Error::need(is_int($v['revision']??null)&&is_array($v['terms']??null)&&is_array($v['source_ids']??null)&&is_array($v['audit']??null),'CAPACITY_UNAVAILABLE');return $v;
 }
 public static function update(int $revision,array $terms,array $sourceIds,int $actor): array {
  CDCA_C2_Error::need(function_exists('current_user_can')&&current_user_can('manage_options')&&$actor===get_current_user_id(),'EDITOR_FORBIDDEN');
  CDCA_C2_Error::need(count($terms)<=1000&&count(array_unique($terms))===count($terms),'WARNING_DENIED');foreach($terms as $t){CDCA_C2_Error::need(is_string($t)&&mb_strlen($t)<=80&&preg_match('/^[^\W\d_]+$/uD',$t),'WARNING_DENIED');}
  $entries=CDCA_C2_Story::data('source-domains')['entries'];CDCA_C2_Error::need(!array_diff($sourceIds,array_column($entries,'id')),'SOURCE_URL_DENIED');
  $root=self::root();CDCA_C2_Error::need(is_dir($root)&&realpath($root)===$root&&!is_link($root)&&(fileperms($root)&0077)===0,'CAPACITY_UNAVAILABLE');$lock=$root.'/.lock';CDCA_C2_Error::need(!is_link($lock),'CAPACITY_UNAVAILABLE');$h=fopen($lock,'c');CDCA_C2_Error::need($h!==false,'CAPACITY_UNAVAILABLE');chmod($lock,0600);CDCA_C2_Error::need(flock($h,LOCK_EX|LOCK_NB),'CAPACITY_UNAVAILABLE');$tmp=null;
  try{$old=self::read();CDCA_C2_Error::need($old['revision']===$revision&&count($old['audit'])<5000,'INPUT_CHANGED');$v=['revision'=>$revision+1,'terms'=>array_values($terms),'source_ids'=>array_values(array_unique($sourceIds)),'audit'=>array_merge($old['audit'],[['at'=>gmdate('Y-m-d\TH:i:s\Z'),'actor'=>$actor,'old_sha256'=>hash('sha256',json_encode($old)),'terms_added'=>array_values(array_diff($terms,$old['terms'])),'terms_removed'=>array_values(array_diff($old['terms'],$terms)),'sources'=>$sourceIds]])];$bytes=json_encode($v,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE);CDCA_C2_Error::need(strlen($bytes)<=1048576,'CAPACITY_UNAVAILABLE');$tmp=$root.'/.policy-'.bin2hex(random_bytes(8));$f=fopen($tmp,'x');CDCA_C2_Error::need($f!==false,'CAPACITY_UNAVAILABLE');chmod($tmp,0600);try{CDCA_C2_Error::need(fwrite($f,$bytes)===strlen($bytes)&&fflush($f)&&fsync($f),'CAPACITY_UNAVAILABLE');}finally{fclose($f);}CDCA_C2_Error::need(rename($tmp,$root.'/policy.json'),'CAPACITY_UNAVAILABLE');return $v;
  }finally{if($tmp&&is_file($tmp)){unlink($tmp);}flock($h,LOCK_UN);fclose($h);}
 }
}
class CDCA_C2_Story_HTTP extends CDCA_C2_Vendor_HTTP {
 protected static function permittedHosts(): array {
  $ids=CDCA_C2_Editorial_Data::read()['source_ids'];$hosts=[];foreach(CDCA_C2_Story::data('source-domains')['entries'] as $entry){if(in_array($entry['id'],$ids,true)){$hosts=array_merge($hosts,$entry['hosts']);}}return array_values(array_unique($hosts));
 }
 public static function matchEntry(string $url,array $ids): array {
  $entries=CDCA_C2_Story::data('source-domains')['entries'];$hosts=[];foreach($entries as $e){if(in_array($e['id'],$ids,true)){$hosts=array_merge($hosts,$e['hosts']);}}
  try{$p=parent::url($url,array_values(array_unique($hosts)));}catch(Throwable $e){throw new CDCA_C2_Error('SOURCE_URL_DENIED');}
  CDCA_C2_Error::need(!preg_match('~%2[ef]|%5c|\\\\|(?:^|/)\.\.(?:/|$)~i',$p['path']??'/'),'SOURCE_URL_DENIED');$matched=[];if($p['host']==='classic.drupal.org'){CDCA_C2_Error::need(preg_match('~'.CDCA_C2_HTTP_Codec::policy()['drupal_redirect']['path_pattern'].'~D',$p['path']??'')===1,'SOURCE_PATH_DENIED');}
  // An entry with a condition is a general rule: a site or project with an entry of its own, also one the owner switched off, is never read through it.
  $named=false;foreach($entries as $e){if(!in_array($p['host'],$e['hosts'],true)||!array_filter($e['path_prefixes'],static fn($prefix)=>str_starts_with($p['path']??'/',$prefix))||(isset($e['path_pattern'])&&preg_match('~'.$e['path_pattern'].'~D',$p['path']??'/')!==1)){continue;}$named=$named||!isset($e['condition']);if(in_array($e['id'],$ids,true)){$matched[]=$e;}}
  if($named){$matched=array_values(array_filter($matched,static fn($e)=>!isset($e['condition'])));}CDCA_C2_Error::need(count($matched)===1,'SOURCE_PATH_DENIED');return $matched[0];
 }
 /** The vendor's own machine-readable copy of the same advisory, where the approved entry lists one; otherwise the address itself. */
 public static function official(string $url,?string $cve): string {
  foreach(CDCA_C2_Story::data('source-domains')['entries'] as $e){foreach($e['official_json']??[] as $rule){if(preg_match('~'.$rule['from'].'~D',$url,$m)!==1){continue;}
   $to=strtr($rule['to'],['{1}'=>strtolower($m[1]??''),'{2}'=>strtolower($m[2]??''),'{cve_year}'=>$cve!==null?substr($cve,4,4):'']);if(str_contains($to,'{')||str_contains(substr($to,8),'//')){continue;}return $to;}}return $url;
 }
 /** KEV / NVD spellings of the vendors of one registry entry, reviewed by the owner with the registry. */
 public static function vendorNames(): array {return array_values(array_filter(array_map(static fn($e)=>$e['role']==='vendor_advisory'?($e['vendor_names']??[]):[],CDCA_C2_Story::data('source-domains')['entries'])));}
 public static function vendorMatches(array $entry,string $vendor): bool {$v=CDCA_C2_Identity_Policy::norm($vendor);return $v===CDCA_C2_Identity_Policy::norm($entry['independence_group'])||in_array($v,array_map([CDCA_C2_Identity_Policy::class,'norm'],$entry['vendor_names']??[]),true);}
 public static function entry(string $url): array {return self::matchEntry($url,CDCA_C2_Editorial_Data::read()['source_ids']);}
 protected function policy(string $url): void {if(parse_url($url,PHP_URL_PATH)!=='/robots.txt'){self::entry($url);}parent::policy($url);}
 public function fetch(string $url): array {self::entry($url);return parent::fetch($url);}
}
