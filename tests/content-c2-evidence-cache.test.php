<?php
declare(strict_types=1);define('ABSPATH','/isolated-c2-cache/');define('CDCA_C2_ISOLATED_TEST',true);
function cdca_stage(){return true;}function current_user_can($c){return true;}function get_current_user_id(){return 1;}
$p=__DIR__.'/../wp-content/plugins/cyberdat-content';foreach(['error','json','unicode','vendor','vendor-http','story','editorial-data','identity-policy','evidence-cache'] as $m){require_once $p.'/includes/c2/'.$m.'.php';}
$root=sys_get_temp_dir().'/c2-cache-'.bin2hex(random_bytes(5));mkdir($root,0700);$ed=$root.'/editorial';mkdir($ed,0700);$GLOBALS['cdca_story_data_root']=$ed;CDCA_C2_Editorial_Data::update(0,[],['drupal'],1);$GLOBALS['cdca_evidence_cache_root']=$root;
class CachedFixtureHTTP extends CDCA_C2_Cached_Story_HTTP {
 public int $calls=0;protected function policy(string $url):void{if(parse_url($url,PHP_URL_PATH)!=='/robots.txt'){self::entry($url);}}protected function resolve(string $host):array{return ['1.1.1.1'];}protected function wait(float $s):void{}protected function send(string $url,array $p,string $ip,int $limit):array{++$this->calls;return ['http'=>str_ends_with($url,'/robots.txt')?404:200,'headers'=>['content-type'=>'text/html'],'body'=>'<article><p>Drupal core synthetic security bulletin.</p></article>'];}
}
$checks=[];function check($id,$yes){global $checks;if(!$yes){throw new RuntimeException($id);}$checks[]=$id;}
try{
 $requests=0;$h=new CachedFixtureHTTP(null,static function()use(&$requests){++$requests;});$url='https://www.drupal.org/sa-core-synthetic-cache';$a=$h->fetch($url);$b=$h->fetch($url);check('second-use-no-http-or-budget-charge',$h->calls===2&&$requests===2&&$a['body']===$b['body']);check('cache-keeps-original-retrieval-time',isset($b['cached_at']));$file=$root.'/'.hash('sha256',$url).'.json';check('private-mode-0600',(fileperms($file)&0077)===0);
 $v=json_decode(file_get_contents($file),true);$v['body_sha256']=str_repeat('0',64);file_put_contents($file,json_encode($v));$h->fetch($url);check('invalid-checksum-refetched',$h->calls===3);
 $v=json_decode(file_get_contents($file),true);$v['expires']=time()-1;file_put_contents($file,json_encode($v));$h->fetch($url);check('expired-response-refetched',$h->calls===4);
 foreach(['http://www.drupal.org/sa-core-test','https://evil.example/sa-core-test','https://www.drupal.org/other-path'] as $u){$bad=false;try{$h->fetch($u);}catch(CDCA_C2_Error $e){$bad=true;}check('url-denied-'.$u,$bad);}
 $root2=$root.'/bad';mkdir($root2,0755);$GLOBALS['cdca_evidence_cache_root']=$root2;$bad=false;try{$h->fetch($url);}catch(CDCA_C2_Source_Infrastructure $e){$bad=$e->getMessage()==='EVIDENCE_CACHE_UNAVAILABLE';}check('insecure-cache-fails-closed',$bad);rmdir($root2);
 echo json_encode(['status'=>'PASS','evidence_cache_checks'=>count($checks)]),"\n";
}finally{foreach(glob($ed.'/{*,.*}',GLOB_BRACE) as $f){if(is_file($f)){unlink($f);}}rmdir($ed);foreach(glob($root.'/{*,.*}',GLOB_BRACE) as $f){if(is_file($f)){unlink($f);}}rmdir($root);}
