<?php
/**
 * The transport of AI News is the vendor transport of C2 with the same rules: HTTPS, robots.txt, public addresses, five seconds between
 * requests, six requests, no cookies, the same name of the client. It may read only the addresses of its one source.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
class CDCA_AI_HTTP extends CDCA_C2_Vendor_HTTP {
 public function __construct(private array $source,?callable $admission=null){parent::__construct(CDCA_AI_Sources::hosts([$source]),$admission);}
 protected static function permittedHosts(): array {return CDCA_AI_Sources::hosts(CDCA_AI_Sources::all());}
 /** Two lists have a fixed query of their own (the model list of Hugging Face); no other address may carry one. robots.txt judges the query too. */
 public static function url(string $url,array $allowed): array {
  $bare=self::bare($url);$p=parent::url($bare,$allowed);if($bare!==$url){$p['path'].='?'.substr($url,strlen($bare)+1);}return $p;
 }
 private static function bare(string $url): string {if(str_contains($url,'?')){foreach(CDCA_AI_Sources::all() as $s){if($s['url']===$url){return explode('?',$url,2)[0];}}}return $url;}
 protected function provenanceValid(array $v): bool {foreach(['original_url','final_url'] as $k){$v[$k]=self::bare((string)$v[$k]);}return parent::provenanceValid($v);}
 protected function policy(string $url): void {if(parse_url($url,PHP_URL_PATH)!=='/robots.txt'){CDCA_C2_Error::need(CDCA_AI_Sources::allows($url,$this->source),'SOURCE_PATH_DENIED');}parent::policy($url);}
 /** A feed names itself application/rss+xml and a model card text/markdown; for the checks of the body they are XML and text. */
 public static function type(string $type): string {return preg_replace(['~^\s*application/(?:rss|atom)\+xml\b~i','~^\s*text/(?:x-)?markdown\b~i'],['application/xml','text/plain'],$type);}
 protected function send(string $url,array $p,string $ip,int $limit): array {$r=parent::send($url,$p,$ip,$limit);if(isset($r['headers']['content-type'])){$r['headers']['content-type']=self::type($r['headers']['content-type']);}return $r;}
}
