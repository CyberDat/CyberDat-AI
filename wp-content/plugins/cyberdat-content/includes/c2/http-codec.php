<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
require_once __DIR__.'/identity-policy.php';
/** Owner-scoped enrichment transport rules. Never used for worker/API request bodies. */
final class CDCA_C2_HTTP_Codec {
 public static function policy():array {return CDCA_C2_Identity_Policy::data('retrieval-policy');}
 private static function url(string $url):array|false {
  if(strlen($url)>2048||preg_match('/[\x00-\x20\\\\]/',$url)){return false;}$p=parse_url($url);
  return $p&&($p['scheme']??'')==='https'&&!isset($p['user'])&&!isset($p['pass'])&&!isset($p['query'])&&!isset($p['fragment'])&&($p['port']??443)===443?$p:false;
 }
 public static function drupalRedirect(string $original,string $from,string $to):bool {
  $r=self::policy()['drupal_redirect'];$o=self::url($original);$a=self::url($from);$b=self::url($to);
  return $o&&$a&&$b&&in_array($o['host']??'',$r['source_hosts'],true)&&($a['host']??'')===$o['host']&&($b['host']??'')===$r['target_host']&&preg_match('~'.$r['path_pattern'].'~D',$o['path']??'')===1&&rtrim($a['path']??'','/')===rtrim($o['path'],'/')&&rtrim($b['path']??'','/')===rtrim($o['path'],'/');
 }
 public static function provenance(array $v):bool {
  $o=$v['original_url']??null;$final=$v['final_url']??null;$chain=$v['redirects']??null;if(!is_string($o)||!is_string($final)||!is_array($chain)||!array_is_list($chain)||count($chain)>2||!self::url($o)||!self::url($final)){return false;}
  $p=self::policy();if((parse_url($o,PHP_URL_HOST))===$p['drupal_redirect']['target_host']){return false;}$previous=$o;$crossed=false;
  foreach($chain as $r){if(!is_array($r)||($r['from']??null)!==$previous||!is_string($r['to']??null)||!self::url($r['to'])||!in_array($r['status']??null,[301,302,303,307,308],true)){return false;}
   if(parse_url($r['from'],PHP_URL_HOST)!==parse_url($r['to'],PHP_URL_HOST)){if($crossed||!self::drupalRedirect($o,$r['from'],$r['to'])){return false;}$crossed=true;}$previous=$r['to'];
  }
  if($previous!==$final||($v['policy']??null)!==$p['policy']){return false;}
  if(parse_url($final,PHP_URL_HOST)===$p['drupal_redirect']['target_host']&&!$crossed){return false;}
  foreach(['wire_sha256','decoded_sha256'] as $k){if(!is_string($v[$k]??null)||preg_match('/^[a-f0-9]{64}$/D',$v[$k])!==1){return false;}}
  $raw=$v['wire_bytes']??null;$size=$v['decoded_bytes']??null;if(!is_int($raw)||!is_int($size)||$raw<0||$raw>$p['wire_limit_bytes']||$size<0||$size>$p['decoded_limit_bytes']||!in_array($v['media_type']??null,$p['text_types'],true)||!in_array($v['content_encoding']??null,['identity','gzip'],true)){return false;}
  return $v['content_encoding']==='identity'?($raw===$size&&$v['wire_sha256']===$v['decoded_sha256']):($size<=$raw*$p['max_compression_ratio']);
 }
 /** Output is a private file stream, never an accumulated decoded string. Caller closes it. */
 public static function decodeStream(string $wire,string $encoding,int $wireLimit,string $type='',bool $gzDocument=false,?float $deadline=null,?int $decodedCap=null):array {
  $p=self::policy();if(!in_array($wireLimit,[$p['robots_limit_bytes'],$p['wire_limit_bytes']],true)||strlen($wire)>$wireLimit){return ['error'=>'RESPONSE_TOO_LARGE'];}
  $encoding=strtolower(trim($encoding));$type=strtolower(trim(explode(';',$type)[0]));$gzip=$encoding==='gzip'||($gzDocument&&in_array($encoding,['','identity'],true));
  if(!in_array($encoding,['','identity','gzip'],true)){return ['error'=>'RESPONSE_ENCODING_UNSUPPORTED'];}
  if($gzip&&!str_starts_with($wire,"\x1f\x8b")){return ['error'=>'RESPONSE_ENCODING_INVALID'];}
  $limit=$wireLimit===$p['robots_limit_bytes']?$p['robots_limit_bytes']:$p['decoded_limit_bytes'];if($decodedCap!==null){if($decodedCap<1||$decodedCap>$limit){return ['error'=>'RESPONSE_TOO_LARGE'];}$limit=$decodedCap;}$deadline??=microtime(true)+$p['http_timeout_seconds'];$file=tmpfile();if($file===false){return ['error'=>'CAPACITY_UNAVAILABLE'];}$uri=stream_get_meta_data($file)['uri'];chmod($uri,0600);$ok=false;
  try{
   $written=0;$hash=hash_init('sha256');$write=static function(string $chunk)use($file,&$written,$limit,$gzip,$wire,$p,$deadline,$hash):void {
    if(microtime(true)>=$deadline){throw new RuntimeException('RESPONSE_DECODE_TIMEOUT');}if($written+strlen($chunk)>$limit){throw new RuntimeException('RESPONSE_TOO_LARGE');}if($gzip&&$written+strlen($chunk)>strlen($wire)*$p['max_compression_ratio']){throw new RuntimeException('RESPONSE_COMPRESSION_RATIO_EXCEEDED');}
    if(fwrite($file,$chunk)!==strlen($chunk)){throw new RuntimeException('CAPACITY_UNAVAILABLE');}$written+=strlen($chunk);hash_update($hash,$chunk);
   };
   if($gzip){$stream=@inflate_init(ZLIB_ENCODING_GZIP);if($stream===false){throw new RuntimeException('RESPONSE_ENCODING_INVALID');}$offset=0;
    while($offset<strlen($wire)){$chunk=substr($wire,$offset,$p['chunk_bytes']);$offset+=strlen($chunk);$decoded=@inflate_add($stream,$chunk,ZLIB_SYNC_FLUSH);if($decoded===false){throw new RuntimeException('RESPONSE_ENCODING_INVALID');}$write($decoded);unset($decoded);if(inflate_get_status($stream)===ZLIB_STREAM_END){break;}}
    if(inflate_get_status($stream)!==ZLIB_STREAM_END||inflate_get_read_len($stream)!==strlen($wire)){throw new RuntimeException('RESPONSE_ENCODING_INVALID');}
   }else{for($offset=0;$offset<strlen($wire);$offset+=65536){$write(substr($wire,$offset,65536));}}
   rewind($file);$prefix=fread($file,512);if(str_starts_with($prefix,"\x1f\x8b")){throw new RuntimeException('RESPONSE_ENCODING_INVALID');}
   if(preg_match('/^(?:PK\x03\x04|PK\x05\x06|PK\x07\x08|7z\xBC\xAF\x27\x1C|Rar!|BZh|\xFD7zXZ\x00)/s',$prefix)||substr($prefix,257,5)==='ustar'){throw new RuntimeException('RESPONSE_ARCHIVE_DENIED');}
   rewind($file);$pending='';while(!feof($file)){$chunk=$pending.fread($file,65536);$pending='';if(preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/',$chunk)){throw new RuntimeException('RESPONSE_NOT_TEXT');}
    if(preg_match('//u',$chunk)!==1){$valid=false;for($n=1;$n<=3&&$n<=strlen($chunk);$n++){if(preg_match('//u',substr($chunk,0,-$n))===1){$pending=substr($chunk,-$n);$valid=true;break;}}if(!$valid){throw new RuntimeException('RESPONSE_NOT_TEXT');}}
    if(microtime(true)>=$deadline){throw new RuntimeException('RESPONSE_DECODE_TIMEOUT');}
   }if($pending!==''){throw new RuntimeException('RESPONSE_NOT_TEXT');}
   if($type===''||($gzip&&in_array($type,$p['gzip_container_types'],true))){$head=ltrim($prefix,"\xEF\xBB\xBF \r\n\t");$type=preg_match('/^<(?:!doctype\s+html|html|article|main|div)\b/i',$head)?'text/html':(preg_match('/^[\[{]/',$head)?'application/json':(str_starts_with($head,'<?xml')?'application/xml':'text/plain'));}
   if(!in_array($type,$p['text_types'],true)){throw new RuntimeException('RESPONSE_NOT_TEXT');}
   rewind($file);$ok=true;return ['stream'=>$file,'wire_sha256'=>hash('sha256',$wire),'decoded_sha256'=>hash_final($hash),'content_encoding'=>$gzip?'gzip':'identity','wire_bytes'=>strlen($wire),'decoded_bytes'=>$written,'media_type'=>$type];
  }catch(RuntimeException $e){return ['error'=>$e->getMessage()];}finally{if(!$ok){fclose($file);}}
 }
 public static function vector(array $v):array {
  if(($v['action']??'')==='redirect'){return ['code'=>self::drupalRedirect($v['original'],$v['from'],$v['to'])?'PASS':'REDIRECT_SCOPE_DENIED'];}
  if(($v['action']??'')==='provenance'){return ['code'=>self::provenance($v['value'])?'PASS':'SOURCE_ORIGIN_INVALID'];}
  $wire=base64_decode($v['body_base64']??'',true);if($wire===false){return ['code'=>'RESPONSE_ENCODING_INVALID'];}$r=self::decodeStream($wire,$v['encoding']??'',(int)($v['limit']??self::policy()['wire_limit_bytes']),$v['type']??'',($v['gz_document']??false)===true,($v['expired']??false)?microtime(true)-1:null);
  if(isset($r['error'])){return ['code'=>$r['error']];}$body=stream_get_contents($r['stream']);fclose($r['stream']);unset($r['stream']);return ['code'=>'PASS','body_sha256'=>hash('sha256',$body)]+$r;
 }
}
