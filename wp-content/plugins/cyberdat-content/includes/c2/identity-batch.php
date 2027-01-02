<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
require_once __DIR__.'/identity-runtime.php';
/** Groups only fresh, target-bound authoritative candidates. No fuzzy/title identity. */
final class CDCA_C2_Identity_Batch {
 private array $index=[];private array $uncertain=[];
 public function __construct(array $rows){
  foreach($rows as $row){$raw=json_decode($row['payload'],true,64,JSON_THROW_ON_ERROR);$cves=array_values(array_unique($raw['cve_ids']??[]));if(count($cves)!==1){continue;}$cve=$cves[0];$r=CDCA_C2_Identity_Runtime::resolve($cve);if($r['decision']!=='resolved'){foreach(CDCA_C2_Identity_Runtime::bulletinUrls($cve) as $url=>$source){$this->uncertain[$url][]=$r;}continue;}
   foreach(self::addresses($cve,$r['target']['vendor']) as $url=>$source){$key=hash('sha256',$url."\0".$r['target']['identity_sha256']);$this->index[$key]['url']=$url;$this->index[$key]['members'][$cve][]=['research_id'=>(int)$row['id'],'cve'=>$cve,'identity'=>$r];}
  }
 }
 /** Approved bulletins of the CVE; without one, the vendor's own CVE record; without that, the advisory of the project that the record of the CVE has to open. */
 private static function addresses(string $cve,string $vendor):array {$urls=CDCA_C2_Identity_Runtime::bulletinUrls($cve);if(!$urls&&($record=CDCA_C2_Identity_Runtime::recordUrl($cve,$vendor))!==null){$urls=[$record=>'cve-program'];}return $urls?:CDCA_C2_Identity_Runtime::bulletinUrls($cve,true);}
 /** Once the vendor's own record decides which product this is, the names CPE has for the parts of it ("asyncos", "linux kernel", "windows 10 1809") are no other products. */
 private static function sameName(array $identity):bool {return in_array($identity['selection']['reason']??'',['VENDOR_RECORD_SCOPE',CDCA_C2_Identity_Policy::policy()['same_name']['reason']],true);}
 public function plan(array $e,array $raw):array {
  $target=CDCA_C2_Identity_Runtime::target($e,$raw);$identity=$target['cve']!==null?CDCA_C2_Identity_Runtime::resolve($target['cve']):null;$out=['evidence'=>$e,'raw'=>$raw,'target'=>$target,'identities'=>$identity?[$identity]:[],'group'=>null,'absorbed'=>[],'excluded_products'=>[]];if($target['cve']===null){return $out;}$key=CDCA_C2_Identity_Policy::key($target['vendor'],$target['product']);$groups=[];
  foreach(self::addresses($target['cve'],$target['vendor']) as $url=>$source){$k=hash('sha256',$url."\0".$key);if(isset($this->index[$k])&&count($this->index[$k]['members'])>=1){$groups[$k]=$this->index[$k];}}
  // Several bulletins of the vendor name this CVE: the one shared by most fresh KEV records, else the first one listed.
  if(count($groups)>1){$best=array_key_first($groups);foreach($groups as $k=>$candidate){if(count($candidate['members'])>count($groups[$best]['members'])){$best=$k;}}$groups=[$best=>$groups[$best]];}if(!$groups){
   // A round-up that also names other CVEs is no source of this story: neither its links nor its metadata are used.
   $out['evidence']['sources']=array_values(array_filter($out['evidence']['sources'],static fn($s)=>in_array($s['source']??'',['kev','nvd'],true)||!array_diff($s['cves']??[],[$target['cve']])));// The numbers stay without a gap: the next source that is read gets the number after the last one.
   $number=0;$out['evidence']['sources']=array_map(static function($s)use(&$number){$s=CDCA_C2_Identity_Runtime::projectKev($s);$s['id']='S'.(++$number);return $s;},$out['evidence']['sources']);$out['evidence']['fragments']=cdca_fragments($out['evidence']['sources']);foreach($identity['selection']['excluded_candidates']??[] as $excluded){if(self::sameName($identity)){continue;}$out['excluded_products'][]=$excluded['product'];}return $out;}$groupKey=array_key_first($groups);$g=$groups[$groupKey];$cves=array_keys($g['members']);sort($cves);CDCA_C2_Auto_Error::need(count($cves)<=CDCA_C2_Identity_Policy::policy()['max_group_cves'],'GROUP_TOO_LARGE');
  $all=[];foreach($g['members'] as $cve=>$members){usort($members,static fn($a,$b)=>$a['research_id']<=>$b['research_id']);$all[]=$members[0];foreach($members as $m){$out['absorbed'][]=$m['research_id'];}}
  usort($all,static fn($a,$b)=>$a['research_id']<=>$b['research_id']);$representative=$all[0]['research_id'];if((int)$e['research_item']!==$representative){throw new CDCA_C2_Auto_Error('GROUP_MEMBER_WAITING');}
  $merged=$e;$sources=[];$members=[];$out['identities']=[];
  foreach($all as $m){$one=cdca_research_evidence($m['research_id'],false);$members[]=['research_id'=>$m['research_id'],'cve'=>$m['cve'],'source_hash'=>$one['source_hash']];$out['identities'][]=$m['identity'];foreach($one['sources'] as $s){if(!in_array($s['source']??'',['kev','nvd'],true)||($s['cves']??[])!==[$m['cve']]){continue;}$sourceKey=cdca_hash([$s['url'],$s['content_hash']]);$sources[$sourceKey]=CDCA_C2_Identity_Runtime::projectKev($s);}}
  CDCA_C2_Auto_Error::need(count($sources)<=19,'GROUP_TOO_LARGE');$merged['sources']=[];foreach($sources as $s){$s['id']='S'.(count($merged['sources'])+1);$merged['sources'][]=$s;}$merged['fragments']=cdca_fragments($merged['sources']);$merged['cves']=$cves;$merged['subject']=$cves[0];$target['cve']=$cves[0];
  foreach($this->uncertain[$g['url']]??[] as $dispute){foreach($dispute['candidates'] as $candidate){if($candidate['identity_sha256']!==$key){$out['excluded_products'][]=$candidate['product'];}}}foreach($out['identities'] as $identity){foreach($identity['selection']['excluded_candidates']??[] as $excluded){if(self::sameName($identity)){continue;}$name=CDCA_C2_Identity_Policy::norm($excluded['product'])===CDCA_C2_Identity_Policy::norm($target['product'])?$excluded['vendor']:$excluded['product'];$out['excluded_products'][]=$name;}}$out['excluded_products']=array_values(array_unique($out['excluded_products']));$out['evidence']=$merged;$out['target']=$target;$out['group']=['policy'=>'c2-bulletin-group/1','bulletin_group_sha256'=>$groupKey,'bulletin_url'=>$g['url'],'bulletin_sha256'=>str_repeat('0',64),'product_sha256'=>$key,'cves'=>$cves,'members'=>$members,'verified_pairs'=>[]];if(isset($identity['selection']['family'])){$out['group']['product_family']=$identity['selection']['family'];}return $out;
 }
 public static function membersSchema(string $p,string $charset):array{return ["CREATE TABLE {$p}c2_import_members (
 job_id bigint(20) unsigned NOT NULL,
 research_item bigint(20) unsigned NOT NULL,
 cve varchar(40) NOT NULL,
 source_hash char(64) NOT NULL,
 product_sha256 char(64) NOT NULL,
 bulletin_group_sha256 char(64) NOT NULL,
 created bigint(20) unsigned NOT NULL,
 PRIMARY KEY  (job_id,research_item),
 KEY cve_product (cve,product_sha256,created),
 KEY bulletin_product (bulletin_group_sha256,created)
) ENGINE=InnoDB $charset;"];}
}
