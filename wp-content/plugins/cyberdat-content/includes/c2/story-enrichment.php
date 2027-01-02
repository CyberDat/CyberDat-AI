<?php
declare(strict_types=1);
defined('ABSPATH') || exit;require_once __DIR__.'/evidence-cache.php';require_once __DIR__.'/identity-policy.php';require_once __DIR__.'/cna.php';require_once __DIR__.'/identity-runtime.php';
/** Explicit owner CLI collection, shared DNS-pinned transport/robots/budgets/PID. */
final class CDCA_C2_Story_Enrichment {
 /** One line for every address the last collection asked: ['url','from'?,'role','result','http'?,'detail'?]. For the editor, never evidence. */
 private static array $journal=[];
 public static function journal(): array {return self::$journal;}
 /** Nothing is read yet for the next topic. */
 public static function forget():void {self::$journal=[];}
 /** The CVEs of this topic a page of the vendor says nothing about: it was received, a reader sees text on it, and the number stands nowhere in it. */
 private static function silent(string $body,array $cves): array {return mb_strlen(self::text($body))<400?[]:array_values(array_diff($cves,CDCA_C2_Scope::cves($body)));}
 private static function text(string $body): string {return trim((string)preg_replace('/\s+/u',' ',html_entity_decode(strip_tags((string)preg_replace('~<(script|style|noscript|template)\b[^>]*>.*?</\1\s*>~is',' ',$body)),ENT_QUOTES|ENT_HTML5,'UTF-8')));}
 /** What a reader without a browser finds on a page that was received and not used. */
 private static function seen(string $body,array $target): string {
  $text=self::text($body);
  if(mb_strlen($text)<400){return preg_match('~\b(?:sign in|log ?in|login)\b~iu',$text)?'PAGE_BEHIND_LOGIN':'PAGE_WITHOUT_TEXT';}
  if($target['cve']!==null&&!in_array($target['cve'],CDCA_C2_Scope::cves($text),true)){return 'PAGE_WITHOUT_CVE';}
  return CDCA_C2_Identity_Policy::namesProduct($text,$target['product'])?'':'PAGE_WITHOUT_PRODUCT';
 }
 public static function collect(int $job,array $legacy,array $target,CDCA_C2_Config $config,?CDCA_C2_Story_HTTP $http=null,?callable $admission=null): array {
  $sources=[];$errors=[];self::$journal=[];$from=[];$fallback=[];$conditional=[];$listed=[];$cves=$legacy['c2_group']['cves']??($target['cve']===null?[]:[$target['cve']]);
  try{
   CDCA_C2_Scope::target($target,$legacy);$http??=new CDCA_C2_Cached_Story_HTTP(null,$admission);$urls=[];$records=[];
   foreach($legacy['evidence']['sources'] as $s){foreach(array_merge($s['notes_links']??[],$s['references']??[]) as $url){try{$entry=CDCA_C2_Story_HTTP::entry($url);if(isset($entry['condition'])){$conditional[$url]=$entry;continue;}$own=$entry['role']==='vendor_advisory'?($target['vendor']!==null&&CDCA_C2_Story_HTTP::vendorMatches($entry,$target['vendor'])?0:2):1;$address=CDCA_C2_Story_HTTP::official($url,$target['cve']);CDCA_C2_Story_HTTP::entry($address);if($entry['role']==='vendor_advisory'&&CDCA_C2_Identity_Runtime::silent($address,$cves)){self::$journal[]=['url'=>$address,'role'=>$entry['role'],'result'=>'PAGE_WITHOUT_CVE','detail'=>'READ_WITHIN_A_DAY'];continue;}$urls[$address]=min($urls[$address]??9,$own);$from[$address]??=$url;if($address!==$url){$fallback[$address]=$url;}}catch(Throwable $e){/* An unapproved reference remains link_only; never fetch it. */}}}
   // The request budget goes to the vendor's own bulletin first, then to CERTs and researchers.
   $order=array_flip(array_keys($urls));uksort($urls,static fn($a,$b)=>[$urls[$a],$order[$a]]<=>[$urls[$b],$order[$b]]);
   // Then the record the vendor itself filed as CNA, before a second bulletin of the same vendor.
   if($target['cve']!==null&&$target['vendor']!==null&&CDCA_C2_CNA::known($target['vendor'])){foreach($legacy['c2_group']['cves']??[$target['cve']] as $cve){try{$address=CDCA_C2_CNA::url($cve);CDCA_C2_Story_HTTP::entry($address);$records[$address]=1;}catch(Throwable $e){/* Not enabled by the owner: never fetched. */}}$first=$urls&&reset($urls)===0?array_slice($urls,0,1,true):[];$urls=$first+$records+$urls;}$family=null;foreach($legacy['c2_identity']??[] as $identity){$family??=$identity['selection']['family']??null;}
   // The record of the CVE, whoever assigned the number: it confirms the name of the product and opens the conditional addresses. Nothing of it becomes evidence here.
   $record=static function(string $cve)use(&$listed,&$errors,$conditional,$http):void {
    if(array_key_exists($cve,$listed)){return;}$listed[$cve]=null;$line=['url'=>'','role'=>'cve_record'];
    try{$line['url']=CDCA_C2_CNA::url($cve);CDCA_C2_Story_HTTP::entry($line['url']);$r=$http->fetch($line['url']);if(isset($r['error'])){$errors[]=['host'=>parse_url($line['url'],PHP_URL_HOST),'reason'=>$r['error'],'retry_after'=>$r['retry_after']??0];self::$journal[]=$line+['result'=>$r['error']]+(isset($r['http'])?['http'=>(int)$r['http']]:[]);return;}
     $listed[$cve]=CDCA_C2_CNA::listed(CDCA_C2_Source_JSON::decode($r['body']),$cve,array_keys($conditional))+['url'=>$r['url'],'response_sha256'=>$r['transport_provenance']['wire_sha256']??hash('sha256',$r['body'])];self::$journal[]=$line+['result'=>'READ','detail'=>'NAMES_ONLY'];
    }catch(Throwable $e){if($e instanceof CDCA_C2_PID_Infrastructure||$e instanceof CDCA_C2_Source_Infrastructure){throw $e;}$error=CDCA_C2_Enrichment::error($e);$errors[]=array_merge(['host'=>parse_url($line['url'],PHP_URL_HOST)],$error);self::$journal[]=$line+['result'=>$error['reason']];}};
   $open=static function(bool $vendor)use(&$listed,&$conditional,$cves):array {$out=[];foreach($conditional as $url=>$entry){if(($entry['role']==='vendor_advisory')!==$vendor){continue;}$allowed=(bool)array_filter($listed,static fn($r)=>CDCA_C2_CNA::permits($entry,$url,$r));unset($conditional[$url]);if($allowed){$out[]=$url;}else{self::$journal[]=['url'=>$url,'role'=>$entry['role'],'result'=>'CONDITION_NOT_MET']+(array_filter($listed)?['silent'=>$cves]:[]);}}return $out;};
   $undecided=static fn(string $reason)=>array_values(array_filter(array_map(static fn($i)=>($i['selection']['reason']??'')===$reason?($i['cve']??$target['cve']):null,$legacy['c2_identity']??[])));
   // Without a page or a record of the vendor the project's own advisory is the bulletin, and nothing is asked before the record that opens it.
   $alone=(!$urls||reset($urls)!==0)&&!$records&&(bool)array_filter($conditional,static fn($e)=>$e['role']==='vendor_advisory');$first=[];
   foreach($undecided(CDCA_C2_Identity_Policy::policy()['same_name']['reason']) as $cve){$record($cve);}if($alone){foreach($cves as $cve){$record($cve);}$first=$open(true);}
   // An advisory has one page and often a machine-readable copy of the same vendor. The one that carries the version tables is asked
   // first (registry, official_json); when it does not come or cannot be read, the page itself is next. Nothing outside the registry.
   $queue=array_merge($first,array_keys($urls));$late=false;$had=[];while(true){if(!$queue){if($late){break;}$late=true;$queue=self::later($sources,$legacy,$target,$family,$cves,$conditional,$record,$open);continue;}$url=array_shift($queue);$r=null;$line=['url'=>$url]+(isset($from[$url])&&$from[$url]!==$url?['from'=>$from[$url]]:[]);
    if(isset($had[rtrim($url,'/')])){continue;}// The same page under its other spelling.
    if(count($sources)>=3){$errors[]=['reason'=>'SOURCE_TRUNCATED'];break;}
    try{$entry=CDCA_C2_Story_HTTP::entry($url);$line['role']=$entry['role'];$r=$http->fetch($url);if(isset($r['error'])){$errors[]=['host'=>parse_url($url,PHP_URL_HOST),'reason'=>$r['error'],'retry_after'=>$r['retry_after']??0];self::$journal[]=$line+['result'=>$r['error']]+(isset($r['http'])?['http'=>(int)$r['http']]:[]);if(isset($fallback[$url])){array_unshift($queue,$fallback[$url]);unset($fallback[$url]);}continue;}foreach([$url,$r['url']??$url] as $same){$had[rtrim($same,'/')]=true;}
     $own=CDCA_C2_CNA::cve($url);if($own!==null&&!isset($listed[$own])){try{$listed[$own]=CDCA_C2_CNA::listed(CDCA_C2_Source_JSON::decode($r['body']),$own,array_keys($conditional))+['url'=>$r['url'],'response_sha256'=>$r['transport_provenance']['wire_sha256']??hash('sha256',$r['body'])];}catch(Throwable $e){/* A record that lists no product confirms none. */}}
     $extractionTarget=$target;if($family!==null){$extractionTarget['family']=$family;}if(isset($legacy['c2_group'])){$extractionTarget['covered_cves']=$legacy['c2_group']['cves'];}$source=CDCA_C2_Enrichment::bulletin($r,$extractionTarget,basename(parse_url($url,PHP_URL_PATH)));$source['story_registry_entry']=$entry['id'];$source['story_role']=$entry['role'];$source['story_retrieval']=$source['vendor_bulletin'];$source['story_retrieval']['domain_policy_revision']='c2-source-domains/2';unset($source['story_retrieval']['advisory_id'],$source['story_retrieval']['retrieved_at']);
     if(!in_array($entry['role'],['vendor_advisory','cve_record'],true)){unset($source['vendor_bulletin']);}$sources[]=$source;self::$journal[]=$line+['result'=>'READ'];
    }catch(Throwable $e){if($e instanceof CDCA_C2_PID_Infrastructure||$e instanceof CDCA_C2_Source_Infrastructure){throw $e;}$error=CDCA_C2_Enrichment::error($e);$errors[]=array_merge(['host'=>parse_url($url,PHP_URL_HOST)],$error);self::$journal[]=$line+['result'=>$error['reason']]+(is_string($r['body']??null)?['detail'=>self::seen($r['body'],$target)]+(($line['role']??'')==='vendor_advisory'&&($quiet=self::silent($r['body'],$cves))?['silent'=>$quiet]+(($r['url']??$url)!==$url?['read'=>$r['url']]:[]):[]):[]);if(isset($fallback[$url])){array_unshift($queue,$fallback[$url]);unset($fallback[$url]);}}
   }
  }catch(Throwable $e){if($e instanceof CDCA_C2_PID_Infrastructure||$e instanceof CDCA_C2_Source_Infrastructure){throw $e;}$errors[]=CDCA_C2_Enrichment::error($e);}
  $payload=['schema'=>'cyberdat-c2-vendor-artifact/1','job_id'=>$job,'legacy_sha256'=>hash('sha256',cdca_json($legacy)),'target'=>$target,'sources'=>$sources,'errors'=>$errors]+(array_filter($listed)?['identity_records'=>array_values(array_filter($listed))]:[]);$raw=CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($payload));CDCA_C2_Error::need(strlen($raw)<=8388608,'CAPACITY_UNAVAILABLE');return ['payload'=>$payload,'seal'=>$config->seal($raw)];
 }
 /** After everything that was asked before this rule existed: the record for a name no page has confirmed, then the conditional addresses it opens. */
 private static function later(array $sources,array $legacy,array $target,?array $family,array $cves,array $conditional,callable $record,callable $open): array {
  $vendor=static fn($s)=>in_array($s['story_role']??'',['vendor_advisory','cve_record'],true);$read=(bool)array_filter($sources,$vendor);
  // The bulletin of this group names none of its CVEs: the topic is planned anew without it, and the requests are kept for that.
  if(!$read&&isset($legacy['c2_group'])&&CDCA_C2_Identity_Runtime::quiet(self::$journal,$legacy['c2_group']['bulletin_url'],$cves)){return [];}
  if(count($family['members']??[])<2){foreach($legacy['c2_identity']??[] as $identity){if(($identity['selection']['vendor_confirmation_required']??false)!==true){continue;}$cve=$identity['cve']??$target['cve'];$named=false;foreach($sources as $s){foreach($vendor($s)?$s['parts']:[] as $p){$named=$named||in_array($cve,CDCA_C2_Scope::cves($p['text']),true)&&CDCA_C2_Identity_Policy::namesProduct($p['text'],$target['product'],$family);}}if(!$named){$record($cve);}}}
  $left=array_filter($conditional,static fn($e)=>$e['role']!=='vendor_advisory'||!$read);if($left&&count($sources)<3){foreach($cves as $cve){$record($cve);}}
  // One vendor is one voice: its project page is not read beside its bulletin or its record.
  return count($sources)>=3?[]:array_merge($read?[]:$open(true),$left?$open(false):[]);
 }
}
