<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
final class CDCA_C2_Source_Infrastructure extends RuntimeException {public function __construct(){parent::__construct('EVIDENCE_CACHE_UNAVAILABLE');}}
/** Private bounded response cache; current transport proof and full PID/scope checks remain mandatory. */
class CDCA_C2_Cached_Story_HTTP extends CDCA_C2_Story_HTTP {
 private function root():string{return defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST?($GLOBALS['cdca_evidence_cache_root']??'/nonexistent-c2-cache'):'/var/lib/cyberdat-staging/content-c2/evidence-cache';}
 private static function checked(array $response,string $url):?array {
  if(!is_string($response['body']??null)||($response['http']??null)!==200){return null;}$transport=$response['transport_provenance']??null;
  if($transport===null){
   // Legacy identity responses are reusable only without a changed final URL or encoding.
   if(($response['url']??null)!==$url||!in_array(strtolower($response['headers']['content-encoding']??'identity'),['identity',''],true)||parse_url($url,PHP_URL_HOST)==='classic.drupal.org'){return null;}
   $wire=$response['body'];
  }else{
   if(!is_array($transport)||!CDCA_C2_HTTP_Codec::provenance($transport)||$transport['original_url']!==$url||$transport['final_url']!==($response['url']??null)||!hash_equals($transport['decoded_sha256'],hash('sha256',$response['body']))){return null;}
   $wire=$transport['content_encoding']==='gzip'?base64_decode($response['wire_body_base64']??'',true):$response['body'];if($wire===false||strlen($wire)!==$transport['wire_bytes']||!hash_equals($transport['wire_sha256'],hash('sha256',$wire))){return null;}
  }
  $r=CDCA_C2_HTTP_Codec::decodeStream($wire,$transport['content_encoding']??'identity',2097152,$response['headers']['content-type']??'');if(isset($r['error'])){return null;}fclose($r['stream']);unset($r['stream']);
  if(!hash_equals($r['decoded_sha256'],hash('sha256',$response['body']))){return null;}
  if($transport===null){$response['transport_provenance']=['policy'=>CDCA_C2_HTTP_Codec::policy()['policy'],'original_url'=>$url,'final_url'=>$url,'redirects'=>[]]+$r;}elseif($r['media_type']!==$transport['media_type']||$r['decoded_bytes']!==$transport['decoded_bytes']){return null;}
  return $response;
 }
 public function fetch(string $url):array {
  self::entry($url);$root=$this->root();$policy=CDCA_C2_Identity_Policy::policy();if(realpath($root)!==$root||is_link($root)||(fileperms($root)&0077)!==0||!is_writable($root)){throw new CDCA_C2_Source_Infrastructure();}
  $key=hash('sha256',$url);$path=$root.'/'.$key.'.json';$lock=$root.'/.lock';if(is_link($lock)){throw new CDCA_C2_Source_Infrastructure();}$handle=fopen($lock,'c');if(!$handle){throw new CDCA_C2_Source_Infrastructure();}chmod($lock,0600);if(!flock($handle,LOCK_EX|LOCK_NB)){fclose($handle);throw new CDCA_C2_Source_Infrastructure();}$temp=null;
  try{
   if(is_file($path)&&!is_link($path)&&filesize($path)<8388608&&(fileperms($path)&0077)===0){$saved=json_decode(file_get_contents($path),true,64);if(is_array($saved)&&($saved['url']??null)===$url&&($saved['expires']??0)>time()&&($saved['fetched']??PHP_INT_MAX)<=time()&&is_array($saved['response']??null)&&hash_equals($saved['body_sha256']??'',hash('sha256',$saved['response']['body']??''))){$checked=self::checked($saved['response'],$url);if($checked!==null){return $checked+['cached_at'=>gmdate('Y-m-d\TH:i:s\Z',$saved['fetched'])];}}}
   $response=parent::fetch($url);if(isset($response['error'])){return $response;}$files=glob($root.'/*.json');$bytes=0;$count=0;foreach($files as $f){if(is_link($f)){throw new CDCA_C2_Source_Infrastructure();}if(filemtime($f)+$policy['cache_ttl_seconds']<time()){unlink($f);}else{$bytes+=filesize($f);++$count;}}
   $data=['url'=>$url,'fetched'=>time(),'expires'=>time()+$policy['cache_ttl_seconds'],'body_sha256'=>hash('sha256',$response['body']),'response'=>$response];$raw=json_encode($data,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);if(strlen($raw)>=8388608||($count>= $policy['cache_max_files']&&!is_file($path))||$bytes+strlen($raw)-(is_file($path)?filesize($path):0)>$policy['cache_max_bytes']){throw new CDCA_C2_Source_Infrastructure();}
   $temp=$root.'/.cache-'.bin2hex(random_bytes(6));$f=fopen($temp,'xb');if(!$f){throw new CDCA_C2_Source_Infrastructure();}chmod($temp,0600);try{if(fwrite($f,$raw)!==strlen($raw)||!fflush($f)||!fsync($f)){throw new CDCA_C2_Source_Infrastructure();}}finally{fclose($f);}if(!rename($temp,$path)){throw new CDCA_C2_Source_Infrastructure();}return $response;
  }finally{if($temp&&file_exists($temp)){unlink($temp);}flock($handle,LOCK_UN);fclose($handle);}
 }
}
