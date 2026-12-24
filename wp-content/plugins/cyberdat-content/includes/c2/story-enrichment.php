<?php
declare(strict_types=1);
defined('ABSPATH') || exit;require_once __DIR__.'/evidence-cache.php';require_once __DIR__.'/identity-policy.php';require_once __DIR__.'/cna.php';
/** Explicit owner CLI collection, shared DNS-pinned transport/robots/budgets/PID. */
final class CDCA_C2_Story_Enrichment {
 public static function collect(int $job,array $legacy,array $target,CDCA_C2_Config $config,?CDCA_C2_Story_HTTP $http=null,?callable $admission=null): array {
  $sources=[];$errors=[];
  try{
   CDCA_C2_Scope::target($target,$legacy);$http??=new CDCA_C2_Cached_Story_HTTP(null,$admission);$urls=[];$records=[];
   foreach($legacy['evidence']['sources'] as $s){foreach(array_merge($s['notes_links']??[],$s['references']??[]) as $url){try{$entry=CDCA_C2_Story_HTTP::entry($url);$own=$entry['role']==='vendor_advisory'?($target['vendor']!==null&&CDCA_C2_Story_HTTP::vendorMatches($entry,$target['vendor'])?0:2):1;$address=CDCA_C2_Story_HTTP::official($url,$target['cve']);CDCA_C2_Story_HTTP::entry($address);$urls[$address]=min($urls[$address]??9,$own);}catch(Throwable $e){/* An unapproved reference remains link_only; never fetch it. */}}}
   // The request budget goes to the vendor's own bulletin first, then to CERTs and researchers.
   $order=array_flip(array_keys($urls));uksort($urls,static fn($a,$b)=>[$urls[$a],$order[$a]]<=>[$urls[$b],$order[$b]]);
   // Then the record the vendor itself filed as CNA, before a second bulletin of the same vendor.
   if($target['cve']!==null&&$target['vendor']!==null&&CDCA_C2_CNA::known($target['vendor'])){foreach($legacy['c2_group']['cves']??[$target['cve']] as $cve){try{$address=CDCA_C2_CNA::url($cve);CDCA_C2_Story_HTTP::entry($address);$records[$address]=1;}catch(Throwable $e){/* Not enabled by the owner: never fetched. */}}$first=$urls&&reset($urls)===0?array_slice($urls,0,1,true):[];$urls=$first+$records+$urls;}$family=null;foreach($legacy['c2_identity']??[] as $identity){$family??=$identity['selection']['family']??null;}
   foreach(array_keys($urls) as $url){
    if(count($sources)>=3){$errors[]=['reason'=>'SOURCE_TRUNCATED'];break;}
    try{$entry=CDCA_C2_Story_HTTP::entry($url);$r=$http->fetch($url);if(isset($r['error'])){$errors[]=['host'=>parse_url($url,PHP_URL_HOST),'reason'=>$r['error'],'retry_after'=>$r['retry_after']??0];continue;}
     $extractionTarget=$target;if($family!==null){$extractionTarget['family']=$family;}if(isset($legacy['c2_group'])){$extractionTarget['covered_cves']=$legacy['c2_group']['cves'];}$source=CDCA_C2_Enrichment::bulletin($r,$extractionTarget,basename(parse_url($url,PHP_URL_PATH)));$source['story_registry_entry']=$entry['id'];$source['story_role']=$entry['role'];$source['story_retrieval']=$source['vendor_bulletin'];$source['story_retrieval']['domain_policy_revision']='c2-source-domains/2';unset($source['story_retrieval']['advisory_id'],$source['story_retrieval']['retrieved_at']);
     if(!in_array($entry['role'],['vendor_advisory','cve_record'],true)){unset($source['vendor_bulletin']);}$sources[]=$source;
    }catch(Throwable $e){if($e instanceof CDCA_C2_PID_Infrastructure||$e instanceof CDCA_C2_Source_Infrastructure){throw $e;}$errors[]=array_merge(['host'=>parse_url($url,PHP_URL_HOST)],CDCA_C2_Enrichment::error($e));}
   }
  }catch(Throwable $e){if($e instanceof CDCA_C2_PID_Infrastructure||$e instanceof CDCA_C2_Source_Infrastructure){throw $e;}$errors[]=CDCA_C2_Enrichment::error($e);}
  $payload=['schema'=>'cyberdat-c2-vendor-artifact/1','job_id'=>$job,'legacy_sha256'=>hash('sha256',cdca_json($legacy)),'target'=>$target,'sources'=>$sources,'errors'=>$errors];$raw=CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($payload));CDCA_C2_Error::need(strlen($raw)<=8388608,'CAPACITY_UNAVAILABLE');return ['payload'=>$payload,'seal'=>$config->seal($raw)];
 }
}
