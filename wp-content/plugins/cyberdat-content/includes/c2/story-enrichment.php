<?php
declare(strict_types=1);
defined('ABSPATH') || exit;require_once __DIR__.'/evidence-cache.php';require_once __DIR__.'/identity-policy.php';require_once __DIR__.'/cna.php';
/** Explicit owner CLI collection, shared DNS-pinned transport/robots/budgets/PID. */
final class CDCA_C2_Story_Enrichment {
 /** One line for every address the last collection asked: ['url','from'?,'role','result','http'?,'detail'?]. For the editor, never evidence. */
 private static array $journal=[];
 public static function journal(): array {return self::$journal;}
 /** What a reader without a browser finds on a page that was received and not used. */
 private static function seen(string $body,array $target): string {
  $text=trim((string)preg_replace('/\s+/u',' ',html_entity_decode(strip_tags((string)preg_replace('~<(script|style|noscript|template)\b[^>]*>.*?</\1\s*>~is',' ',$body)),ENT_QUOTES|ENT_HTML5,'UTF-8')));
  if(mb_strlen($text)<400){return preg_match('~\b(?:sign in|log ?in|login)\b~iu',$text)?'PAGE_BEHIND_LOGIN':'PAGE_WITHOUT_TEXT';}
  if($target['cve']!==null&&!in_array($target['cve'],CDCA_C2_Scope::cves($text),true)){return 'PAGE_WITHOUT_CVE';}
  return CDCA_C2_Identity_Policy::namesProduct($text,$target['product'])?'':'PAGE_WITHOUT_PRODUCT';
 }
 public static function collect(int $job,array $legacy,array $target,CDCA_C2_Config $config,?CDCA_C2_Story_HTTP $http=null,?callable $admission=null): array {
  $sources=[];$errors=[];self::$journal=[];$from=[];$fallback=[];
  try{
   CDCA_C2_Scope::target($target,$legacy);$http??=new CDCA_C2_Cached_Story_HTTP(null,$admission);$urls=[];$records=[];
   foreach($legacy['evidence']['sources'] as $s){foreach(array_merge($s['notes_links']??[],$s['references']??[]) as $url){try{$entry=CDCA_C2_Story_HTTP::entry($url);$own=$entry['role']==='vendor_advisory'?($target['vendor']!==null&&CDCA_C2_Story_HTTP::vendorMatches($entry,$target['vendor'])?0:2):1;$address=CDCA_C2_Story_HTTP::official($url,$target['cve']);CDCA_C2_Story_HTTP::entry($address);$urls[$address]=min($urls[$address]??9,$own);$from[$address]??=$url;if($address!==$url){$fallback[$address]=$url;}}catch(Throwable $e){/* An unapproved reference remains link_only; never fetch it. */}}}
   // The request budget goes to the vendor's own bulletin first, then to CERTs and researchers.
   $order=array_flip(array_keys($urls));uksort($urls,static fn($a,$b)=>[$urls[$a],$order[$a]]<=>[$urls[$b],$order[$b]]);
   // Then the record the vendor itself filed as CNA, before a second bulletin of the same vendor.
   if($target['cve']!==null&&$target['vendor']!==null&&CDCA_C2_CNA::known($target['vendor'])){foreach($legacy['c2_group']['cves']??[$target['cve']] as $cve){try{$address=CDCA_C2_CNA::url($cve);CDCA_C2_Story_HTTP::entry($address);$records[$address]=1;}catch(Throwable $e){/* Not enabled by the owner: never fetched. */}}$first=$urls&&reset($urls)===0?array_slice($urls,0,1,true):[];$urls=$first+$records+$urls;}$family=null;foreach($legacy['c2_identity']??[] as $identity){$family??=$identity['selection']['family']??null;}
   // An advisory has one page and often a machine-readable copy of the same vendor. The one that carries the version tables is asked
   // first (registry, official_json); when it does not come or cannot be read, the page itself is next. Nothing outside the registry.
   $queue=array_keys($urls);while($queue){$url=array_shift($queue);$r=null;$line=['url'=>$url]+(isset($from[$url])&&$from[$url]!==$url?['from'=>$from[$url]]:[]);
    if(count($sources)>=3){$errors[]=['reason'=>'SOURCE_TRUNCATED'];break;}
    try{$entry=CDCA_C2_Story_HTTP::entry($url);$line['role']=$entry['role'];$r=$http->fetch($url);if(isset($r['error'])){$errors[]=['host'=>parse_url($url,PHP_URL_HOST),'reason'=>$r['error'],'retry_after'=>$r['retry_after']??0];self::$journal[]=$line+['result'=>$r['error']]+(isset($r['http'])?['http'=>(int)$r['http']]:[]);if(isset($fallback[$url])){array_unshift($queue,$fallback[$url]);unset($fallback[$url]);}continue;}
     $extractionTarget=$target;if($family!==null){$extractionTarget['family']=$family;}if(isset($legacy['c2_group'])){$extractionTarget['covered_cves']=$legacy['c2_group']['cves'];}$source=CDCA_C2_Enrichment::bulletin($r,$extractionTarget,basename(parse_url($url,PHP_URL_PATH)));$source['story_registry_entry']=$entry['id'];$source['story_role']=$entry['role'];$source['story_retrieval']=$source['vendor_bulletin'];$source['story_retrieval']['domain_policy_revision']='c2-source-domains/2';unset($source['story_retrieval']['advisory_id'],$source['story_retrieval']['retrieved_at']);
     if(!in_array($entry['role'],['vendor_advisory','cve_record'],true)){unset($source['vendor_bulletin']);}$sources[]=$source;self::$journal[]=$line+['result'=>'READ'];
    }catch(Throwable $e){if($e instanceof CDCA_C2_PID_Infrastructure||$e instanceof CDCA_C2_Source_Infrastructure){throw $e;}$error=CDCA_C2_Enrichment::error($e);$errors[]=array_merge(['host'=>parse_url($url,PHP_URL_HOST)],$error);self::$journal[]=$line+['result'=>$error['reason']]+(is_string($r['body']??null)?['detail'=>self::seen($r['body'],$target)]:[]);if(isset($fallback[$url])){array_unshift($queue,$fallback[$url]);unset($fallback[$url]);}}
   }
  }catch(Throwable $e){if($e instanceof CDCA_C2_PID_Infrastructure||$e instanceof CDCA_C2_Source_Infrastructure){throw $e;}$errors[]=CDCA_C2_Enrichment::error($e);}
  $payload=['schema'=>'cyberdat-c2-vendor-artifact/1','job_id'=>$job,'legacy_sha256'=>hash('sha256',cdca_json($legacy)),'target'=>$target,'sources'=>$sources,'errors'=>$errors];$raw=CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($payload));CDCA_C2_Error::need(strlen($raw)<=8388608,'CAPACITY_UNAVAILABLE');return ['payload'=>$payload,'seal'=>$config->seal($raw)];
 }
}
