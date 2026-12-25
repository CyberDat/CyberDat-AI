<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/investigation-source.php';
/** The owner's list of publishers whose own investigations need no second source. Only the setting: no HTTP, no database table. */
final class CDCA_C2_Investigation_Publishers {
 public const OPTION='cdca_c2_investigation_publishers';
 private static function need(bool $ok,string $code): void {if(!$ok){throw new RuntimeException($code);}}
 /** The list in force: the owner's setting, else the five publishers approved on 25 December 2026. */
 public static function all(): array {return self::setting()['publishers'];}
 public static function setting(): array {
  $v=function_exists('get_option')?get_option(self::OPTION,null):null;if($v===null||$v===false){return ['revision'=>0,'publishers'=>CDCA_C2_Investigation_Source::policy()['publishers']];}
  $v=is_string($v)?json_decode($v,true):$v;self::need(is_array($v)&&is_int($v['revision']??null)&&is_array($v['publishers']??null),'CAPACITY_UNAVAILABLE');foreach($v['publishers'] as $p){self::entry($p);}return $v;
 }
 /** One entry of the list, or an error: public HTTPS addresses without a query, and names to recognise the publisher by. */
 public static function entry(array $p): array {
  $address=static function($url):bool {if(!is_string($url)||strlen($url)>500||!preg_match('~^https://([a-z0-9-]+\.)+[a-z]{2,24}/[^\s?#%\\\\]*$~D',$url)||preg_match('~/\.\.?(?:/|$)~',$url)){return false;}$h=(string)parse_url($url,PHP_URL_HOST);return !preg_match('/(?:^|\.)(?:localhost|local|internal|test|invalid|example)$|^[0-9.]+$/D',$h);};
  $names=static fn($v,int $least,int $most)=>is_array($v)&&array_is_list($v)&&count($v)>=$least&&count($v)<=$most&&count(array_unique($v))===count($v)&&!array_filter($v,static fn($x)=>!is_string($x)||trim($x)!==$x||mb_strlen($x)<2||mb_strlen($x)>60||preg_match('/[<>\p{C}]/u',$x));
  self::need(array_keys($p)===['id','name','feed','article_prefix','voices','products']&&is_string($p['id'])&&preg_match('/^[a-z0-9][a-z0-9-]{1,39}$/D',$p['id'])===1&&$names([$p['name']],1,1)&&$address($p['feed'])&&$address($p['article_prefix'])&&str_ends_with($p['article_prefix'],'/')&&$names($p['voices'],1,8)&&in_array($p['name'],$p['voices'],true)&&$names($p['products'],0,20),'INVESTIGATION_PUBLISHER_INVALID');return $p;
 }
}
