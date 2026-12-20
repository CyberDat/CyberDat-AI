<?php
declare(strict_types=1);define('ABSPATH','/isolated-c2-retrieval-http/');define('CDCA_C2_ISOLATED_TEST',true);
function cdca_stage(){return true;}function current_user_can($c){return true;}function get_current_user_id(){return 1;}
$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2';foreach(['error','json','unicode','vendor','vendor-http','story','editorial-data','identity-policy','evidence-cache'] as $m){require_once $p.'/'.$m.'.php';}
$root=sys_get_temp_dir().'/c2-retrieval-'.bin2hex(random_bytes(6));mkdir($root,0700);$ed=$root.'/editorial';mkdir($ed,0700);$cache=$root.'/cache';mkdir($cache,0700);$GLOBALS['cdca_story_data_root']=$ed;$GLOBALS['cdca_evidence_cache_root']=$cache;CDCA_C2_Editorial_Data::update(0,[],['drupal','barracuda'],1);
class RetrievalHTTP extends CDCA_C2_Cached_Story_HTTP {
 public array $calls=[];public float $clock=1000;
 public function __construct(public array $responses){parent::__construct();}
 protected function now():float{return $this->clock;}
 protected function policy(string $url):void{if(parse_url($url,PHP_URL_PATH)!=='/robots.txt'){self::entry($url);}}
 protected function resolve(string $host):array{return ['8.8.8.8'];}
 protected function wait(float $s):void{$this->clock+=$s;}
 protected function send(string $url,array $p,string $ip,int $limit):array{$this->calls[]=$url;$r=$this->responses[$url]??['http'=>404,'headers'=>[],'body'=>''];$this->clock+=$r['seconds']??0;unset($r['seconds']);return $r;}
}
$checks=[];function rtCheck(string $name,bool $ok):void{global $checks;if(!$ok){throw new RuntimeException($name);}$checks[]=$name;}
function rtFetch(RetrievalHTTP $h,string $url):array{try{return $h->fetch($url);}catch(CDCA_C2_Error $error){return ['error'=>$error->getMessage()];}}
function rtClear():void{global $cache;foreach(glob($cache.'/*.json') as $f){unlink($f);}}
try{
 $a='https://www.drupal.org/sa-core-2026-9000';$b='https://classic.drupal.org/sa-core-2026-9000';$body='<html><article>Drupal core synthetic CVE-2026-90203 bulletin.</article></html>';$fixtures=[$a=>['http'=>302,'headers'=>['location'=>$b],'body'=>''],$b=>['http'=>200,'headers'=>['content-type'=>'text/html'],'body'=>$body]];
 $h=new RetrievalHTTP($fixtures);$r=$h->fetch($a);rtCheck('official-redirect-read-with-final-robots',!isset($r['error'])&&$h->calls===['https://www.drupal.org/robots.txt',$a,'https://classic.drupal.org/robots.txt',$b]);rtCheck('both-urls-and-wire-sha-preserved',$r['transport_provenance']['original_url']===$a&&$r['transport_provenance']['final_url']===$b&&$r['transport_provenance']['wire_sha256']===hash('sha256',$body)&&count($r['transport_provenance']['redirects'])===1);
 $again=$h->fetch($a);rtCheck('redirect-cache-revalidates-without-network',count($h->calls)===4&&$again['transport_provenance']===$r['transport_provenance']);rtClear();
 $h=new RetrievalHTTP($fixtures);$r=$h->fetch($b);rtCheck('classic-direct-url-without-official-redirect-denied',($r['error']??'')==='REDIRECT_SCOPE_DENIED'&&$h->calls===[]);
 $denied=$fixtures;$denied['https://classic.drupal.org/robots.txt']=['http'=>200,'headers'=>['content-type'=>'text/plain'],'body'=>"User-agent: *\nDisallow: /\n"];$h=new RetrievalHTTP($denied);$r=$h->fetch($a);rtCheck('final-host-robots-denial-enforced',($r['error']??'')==='ROBOTS_DENIED'&&!in_array($b,$h->calls,true));
 foreach(['https://evil.example/sa-core-2026-9000','http://classic.drupal.org/sa-core-2026-9000','https://classic.drupal.org/sa-core-2026-9001','https://classic.drupal.org/user/login','https://drupal.org/sa-core-2026-9000'] as $bad){$denied=$fixtures;$denied[$a]['headers']['location']=$bad;$h=new RetrievalHTTP($denied);$r=rtFetch($h,$a);rtCheck('redirect-scope-denied-'.$bad,isset($r['error'])&&!in_array($bad,$h->calls,true));}
 $denied=$fixtures;$denied[$b]=['http'=>302,'headers'=>['location'=>'https://www.drupal.org/sa-core-2026-9000'],'body'=>''];$h=new RetrievalHTTP($denied);$r=rtFetch($h,$a);rtCheck('classic-cannot-bounce-to-another-host',isset($r['error'])&&count(array_filter($h->calls,fn($u)=>$u===$a))===1);
 rtClear();$u='https://trust.barracuda.com/security/cve-2026-90203';$wire=gzencode($body);$h=new RetrievalHTTP([$u=>['http'=>200,'headers'=>['content-type'=>'text/html','content-encoding'=>'gzip'],'body'=>$wire]]);$r=$h->fetch($u);rtCheck('gzip-native-transport-text-and-provenance',$r['body']===$body&&$r['transport_provenance']['content_encoding']==='gzip'&&$r['transport_provenance']['wire_sha256']===hash('sha256',$wire)&&$r['transport_provenance']['decoded_sha256']===hash('sha256',$body));$again=$h->fetch($u);rtCheck('gzip-cache-rechecks-both-hashes',count($h->calls)===2&&$again['body']===$body);
 $path=$cache.'/'.hash('sha256',$u).'.json';$saved=json_decode(file_get_contents($path),true);$saved['response']['wire_body_base64']=base64_encode(gzencode('different synthetic body'));file_put_contents($path,json_encode($saved));$h->fetch($u);rtCheck('tampered-wire-cache-refetched',count($h->calls)===3);
 rtClear();$h=new RetrievalHTTP([$u=>['http'=>200,'headers'=>['content-type'=>'text/html','content-encoding'=>'gzip'],'body'=>gzencode(gzencode($body))]]);$r=$h->fetch($u);rtCheck('nested-gzip-no-successful-cache',($r['error']??'')==='RESPONSE_ENCODING_INVALID'&&glob($cache.'/*.json')===[]);
 echo json_encode(['status'=>'PASS','retrieval_http_checks'=>count($checks),'network_calls'=>0]),"\n";
}finally{foreach([$cache,$ed,$root] as $dir){foreach(glob($dir.'/{*,.[!.]*}',GLOB_BRACE) as $f){if(is_file($f)){unlink($f);}}rmdir($dir);}}
