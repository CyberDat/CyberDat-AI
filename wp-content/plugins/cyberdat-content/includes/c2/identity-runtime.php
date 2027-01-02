<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
require_once __DIR__.'/identity-policy.php';
/** Read-only projection of official Research records; never trusts product guesses in a feed title. */
final class CDCA_C2_Identity_Runtime {
 public static function equivalences(array $records=[]):array {
  $out=[];foreach(CDCA_C2_Story::data('derivation-policy')['product_aliases'] as $a){$out[]=['vendor'=>$a['vendor'],'alias'=>$a['input'],'canonical_vendor'=>$a['vendor'],'canonical_product'=>$a['canonical'],'approved'=>true,'provenance'=>['source'=>'contract:derivation-policy','sha256'=>hash_file('sha256',dirname(__DIR__,2).'/resources/c2/story/derivation-policy.json'),'version'=>CDCA_C2_Story::data('derivation-policy')['revision'],'locator'=>'/product_aliases']];}
  $vendors=[];$names=[];foreach($records as $r){if(isset($r['vendor'])){$v=CDCA_C2_Identity_Policy::norm($r['vendor']);$vendors[]=$v;foreach($r['products']??[] as $name){$names[$v][CDCA_C2_Identity_Policy::norm($name)]=true;}}if(($r['authority']??null)==='nvd_cpe'&&is_array($r['configurations']??null)){try{foreach(CDCA_C2_Identity_Policy::cpeRows($r['configurations']) as $row){$v=CDCA_C2_Identity_Policy::norm($row['vendor']);$vendors[]=$v;$names[$v][CDCA_C2_Identity_Policy::norm($row['product'])]=true;}}catch(Throwable $e){/* Invalid applicability is rejected by resolve, never guessed here. */}}}$vendors=array_values(array_unique($vendors));
  global $wpdb;$p=$wpdb->prefix.'cdca_';if($vendors&&$wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($p.'identity_registry')))===$p.'identity_registry'){
   $placeholders=implode(',',array_fill(0,count($vendors),'%s'));$rows=$wpdb->get_results($wpdb->prepare("SELECT product_sha256,vendor,product,revision,JSON_EXTRACT(data,'$.aliases') AS aliases FROM {$p}identity_registry WHERE LOWER(REPLACE(vendor,'_',' ')) IN ({$placeholders}) ORDER BY product_sha256 LIMIT 100",...$vendors),ARRAY_A);CDCA_C2_Auto_Error::need(!$wpdb->last_error,'DATABASE_UNAVAILABLE');
   // A truncated registry selection cannot prove absence of a conflicting alias.
   if(count($rows)<100){foreach($rows as $row){$aliases=json_decode($row['aliases'],true,64,JSON_THROW_ON_ERROR);foreach($aliases as $i=>$a){if(!isset($names[CDCA_C2_Identity_Policy::norm($a['vendor'])][CDCA_C2_Identity_Policy::norm($a['value'])])||($a['approval']??null)!=='automatic_authoritative'||($a['candidate_sha256']??null)!==$row['product_sha256']){continue;}$out[]=['vendor'=>$a['vendor'],'alias'=>$a['value'],'canonical_vendor'=>$row['vendor'],'canonical_product'=>$row['product'],'approved'=>true,'provenance'=>['source'=>'private-alias-registry','sha256'=>hash('sha256',$row['aliases']),'version'=>(int)$row['revision'],'locator'=>'/identity_registry/'.$row['product_sha256'].'/aliases/'.$i]];}}}
  }
  $unique=[];foreach($out as $a){$k=CDCA_C2_Identity_Policy::norm($a['vendor'])."\0".CDCA_C2_Identity_Policy::norm($a['alias'])."\0".CDCA_C2_Identity_Policy::key($a['canonical_vendor'],$a['canonical_product']);$unique[$k]??=$a;}return array_values($unique);
 }
 public static function records(string $cve):array {
  global $wpdb;$p=$wpdb->prefix.'cdra_';$rows=$wpdb->get_results($wpdb->prepare("SELECT i.id,i.source,i.payload,i.content_hash,i.canonical_url,i.active FROM {$p}items i JOIN {$p}cves c ON c.item_id=i.id WHERE c.cve=%s AND i.source IN ('kev','nvd') ORDER BY i.id LIMIT 40",$cve),ARRAY_A);CDCA_C2_Auto_Error::need(!$wpdb->last_error,'DATABASE_UNAVAILABLE');$records=[];
  foreach($rows as $row){$raw=json_decode($row['payload'],false,64,JSON_THROW_ON_ERROR);$url=parse_url($row['canonical_url']);$common=['record_id'=>(int)$row['id'],'sha256'=>$row['content_hash'],'cve'=>$cve,'active'=>(int)$row['active']===1,'verified'=>false,'locator'=>'/payload'];
   if($row['source']==='kev'){$o=$raw->cisa_original??null;if(!is_object($o)||($o->cveID??null)!==$cve){continue;}$vendor=$o->vendorProject??null;$product=$o->product??null;if(!is_string($vendor)||!is_string($product)||trim($vendor)===''||trim($product)===''){continue;}
    $verified=($url['scheme']??'')==='https'&&in_array($url['host']??'', ['cisa.gov','www.cisa.gov'],true)&&($url['path']??'')==='/known-exploited-vulnerabilities-catalog';$products=array_map('trim',CDCA_C2_Identity_Policy::familyMembers($product));
    $records[]=array_merge($common,['authority'=>'cisa_kev','verified'=>$verified,'vendor'=>$vendor,'products'=>$products,'locator'=>'/payload/cisa_original','url'=>$row['canonical_url'],'original_product'=>$product,'product_locators'=>array_fill(0,count($products),'/payload/cisa_original/product')]);
   }else{$app=$raw->nvd_applicability??null;$verified=$row['canonical_url']==='https://nvd.nist.gov/vuln/detail/'.$cve&&in_array($cve,$raw->cve_ids??[],true);$configs=null;$unusable=false;
    if($app!==null){$unusable=!is_object($app)||($app->cve??null)!==$cve||($app->schema??null)!=='cyberdat-nvd-applicability/1'||!in_array($app->status??null,['usable','unavailable'],true)||($app->source_url??null)!=='https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds='.rawurlencode($cve)||preg_match('/^[a-f0-9]{64}$/D',$app->record_sha256??'')!==1||preg_match('/^[a-f0-9]{64}$/D',$app->configurations_sha256??'')!==1;if(!$unusable&&($app->status??null)==='usable'){$configs=CDCA_C2_Identity_Policy::native($app->configurations??null);if(!hash_equals($app->configurations_sha256,hash('sha256',json_encode($app->configurations,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE)))){$unusable=true;$configs=null;}}}
    $records[]=array_merge($common,['authority'=>'nvd_cpe','verified'=>$verified,'rejected'=>($raw->vuln_status??'')==='Rejected','configurations'=>$configs,'applicability_unusable'=>$unusable,'locator'=>'/payload/nvd_applicability','url'=>$row['canonical_url']]);
   }
  }return $records;
 }
 public static function resolve(string $cve):array {
  $records=self::records($cve);$input=['cve'=>$cve,'records'=>$records,'reviewed_equivalences'=>self::equivalences($records),'vendor_names'=>CDCA_C2_Story_HTTP::vendorNames()];$r=CDCA_C2_Identity_Policy::resolve($input);$semantic=[];foreach($input['reviewed_equivalences'] as $a){$from=[CDCA_C2_Identity_Policy::norm($a['vendor']),CDCA_C2_Identity_Policy::norm($a['alias'])];$to=[CDCA_C2_Identity_Policy::norm($a['canonical_vendor']),CDCA_C2_Identity_Policy::norm($a['canonical_product'])];if($from!==$to){$semantic[]=[$from,$to];}}$r['input_sha256']=cdca_hash(['cve'=>$cve,'records'=>$records,'equivalence_targets'=>$semantic]);$r['cve']=$cve;
  global $wpdb;$p=$wpdb->prefix.'cdca_';$exists=$wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($p.'identity_cases')));if($exists!==$p.'identity_cases'){return $r;}$row=$wpdb->get_row($wpdb->prepare("SELECT * FROM {$p}identity_cases WHERE cve=%s",$cve),ARRAY_A);
  if($row&&$row['status']==='owner_resolved'&&hash_equals($row['input_hash'],$r['input_sha256'])&&(in_array($r['code'],['PRODUCT_IDENTITY_CONFLICT','MULTIPLE_PRODUCTS'],true)||self::provisional($r))){
   if(self::provisional($r)){$r=self::conflict($r);}$candidates=array_values(array_filter($r['candidates'],static fn($x)=>$x['identity_sha256']===$row['selected_identity_sha256']));if(count($candidates)===1){$r['decision']='resolved';$r['code']='IDENTITY_CONFIRMED';$r['target']=$candidates[0];$r['owner_resolution']=['revision'=>(int)$row['revision'],'input_hash'=>$row['input_hash']];$r['proofs']=array_values(array_filter($r['proofs'],static fn($x)=>$x['candidate_sha256']===$row['selected_identity_sha256']));$r['aliases']=array_values(array_filter($r['aliases'],static fn($x)=>$x['candidate_sha256']===$row['selected_identity_sha256']));}
  }return $r;
 }
 /** KEV and CPE disagree and the record of the CVE decides later. A choice of the owner goes before it. */
 private static function provisional(array $r):bool {return ($r['decision']??'')==='resolved'&&in_array($r['selection']['reason']??'',['VENDOR_RECORD_SCOPE',CDCA_C2_Identity_Policy::policy()['same_name']['reason']],true);}
 /** The same disagreement as a card with every candidate, for the owner. */
 public static function conflict(array $r):array {if(!self::provisional($r)){return $r;}$s=$r['selection'];unset($r['selection']);$r['decision']='card';$r['code']='PRODUCT_IDENTITY_CONFLICT';$r['target']=null;$r['candidates']=array_merge($r['candidates'],$s['excluded_candidates']);usort($r['candidates'],static fn($a,$b)=>strcmp($a['identity_sha256'],$b['identity_sha256']));$r['proofs']=array_merge($r['proofs'],$s['excluded_proofs']);return $r;}
 public static function projectKev(array $source,?array $records=null):array {
  if(($source['source']??null)!=='kev'||count($source['cves']??[])!==1){return $source;}$fields=CDCA_C2_Identity_Policy::kevFields($source,$records??self::records($source['cves'][0]));if($fields){$source['cisa_original']=array_merge($source['cisa_original']??[],$fields);}return $source;
 }
 public static function target(array $e,array $raw):array {
  $cves=array_values(array_unique($raw['cve_ids']??[]));CDCA_C2_Auto_Error::need(count($cves)<=1,'IDENTITY_UNCERTAIN');
  if($cves){$r=self::resolve($cves[0]);CDCA_C2_Auto_Error::need($r['decision']==='resolved',$r['code']);return ['cve'=>$cves[0],'product'=>$r['target']['product'],'vendor'=>$r['target']['vendor']];}
  // Incidents without a CVE use only pinned product context / approved identity records, never popular-products.
  $text=($raw['original_title']??'')."\n".($raw['summary']??'');$matches=[];
  foreach(CDCA_C2_Context31::registry()['records'] as $context){foreach($context['reviewed_target_aliases'] as $alias){if(preg_match('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($alias,'~').'(?![\p{L}\p{M}\p{N}_])~iu',$text)){$product=$context['display_name'];$vendor=$context['vendor_id']??null;if($vendor===null){$vendor=match($context['key']){'drupal-core'=>'Drupal','xen-orchestra'=>'Vates','azure-api-management','microsoft-exchange'=>'Microsoft',default=>null};}if($vendor!==null){$matches[CDCA_C2_Identity_Policy::key($vendor,$product)]=['cve'=>null,'product'=>$product,'vendor'=>$vendor];}}}}
  CDCA_C2_Auto_Error::need(count($matches)===1,'IDENTITY_UNCERTAIN');return array_values($matches)[0];
 }
 /** Verify the artifact against the exact collected brief before deriving any new aliases. */
 public static function attachVerifiedBulletins(array $legacy,array $artifact,int $job,CDCA_C2_Config $config,int $research):array {
  $attached=CDCA_C2_Enrichment::attach($legacy,$artifact,$job,$config);
  if(isset($artifact['payload']['identity_records'])){$attached['c2_identity_records']=$artifact['payload']['identity_records'];}$attached['c2_identity']=self::bulletinAliases($legacy['c2_identity']??[],$artifact['payload']['sources'],$research);
  // KEV may list several bulletins of the vendor for one CVE; the first one that was read and verified binds the group.
  if(isset($attached['c2_group'])){$one=count($attached['c2_group']['cves'])===1;$read=array_values(array_filter($attached['evidence']['sources'],static function($s)use($artifact,$one){if(!isset($s['vendor_bulletin'])||($s['vendor_bulletin']['detector']['decision']??'')!=='clear'){return false;}if(isset($s['cna_record'])){return true;}try{$entry=CDCA_C2_Story_HTTP::entry($s['url']);return $one&&(isset($entry['condition'])||CDCA_C2_Story_HTTP::vendorMatches($entry,(string)$artifact['payload']['target']['vendor']));}catch(Throwable $e){return false;}}));
   if($read&&!in_array($attached['c2_group']['bulletin_url'],$one?array_column($read,'url'):array_column($attached['evidence']['sources'],'url'),true)){$attached['c2_group']['bulletin_url']=$read[0]['url'];$attached['c2_group']['bulletin_group_sha256']=hash('sha256',$read[0]['url']."\0".$attached['c2_group']['product_sha256']);}}
  return $attached;
 }
 public static function bulletinAliases(array $identities,array $sources,int $research):array {
  foreach($identities as &$identity){if($identity['decision']!=='resolved'){continue;}$t=$identity['target'];$names=array_unique([$t['product'],$t['vendor'].' '.$t['product']]);
   foreach($sources as $src){if(!isset($src['vendor_bulletin'])){continue;}foreach($src['parts'] as $i=>$part){foreach($names as $name){preg_match_all('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($name,'~').'(?![\p{L}\p{M}\p{N}_])~iu',$part['text'],$hits,PREG_OFFSET_CAPTURE);foreach($hits[0] as [$value,$offset]){$start=mb_strlen(substr($part['text'],0,$offset));$proof=['record_id'=>$research,'sha256'=>$src['vendor_bulletin']['response_sha256'],'authority'=>'vendor_advisory','locator'=>$part['locator'].'#cp='.$start.':'.($start+mb_strlen($value)),'candidate_sha256'=>$t['identity_sha256'],'source_url'=>$src['url'],'version'=>$src['vendor_bulletin']['extractor_revision'],'retrieved_at'=>$src['vendor_bulletin']['retrieved_at']];$identity['aliases'][]=['value'=>$value,'vendor'=>$t['vendor'],'candidate_sha256'=>$t['identity_sha256'],'proof'=>$proof,'approval'=>'automatic_authoritative'];}}}}
  }unset($identity);return $identities;
 }
 /** [address][CVE]: pages of vendors that were read within the last day and say nothing about this CVE. Such a page is no bulletin of it. */
 private static array $silent=[];
 /** What the collections of the last day wrote down (journal BULLETIN_SOURCES). For a CVE that has its article or is a repeat it holds as long as the topics live: it must not keep a new topic waiting. */
 public static function recall(int $now):void {
  global $wpdb;$t=$wpdb->prefix.'cdca_c2_import_audit';self::$silent=[];if($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($t)))!==$t){return;}
  $week=$now-86400*(1+CDCA_C2_Auto_Policy::data()['candidate_age_days']);$told=array_column($wpdb->get_results($wpdb->prepare("SELECT DISTINCT cve FROM {$wpdb->prefix}cdca_c2_import_members WHERE created>%d UNION SELECT c.cve FROM {$t} a JOIN {$wpdb->prefix}cdra_cves c ON c.item_id=a.research_item WHERE a.code='DUPLICATE_14_DAYS' AND a.created>%d",$week,$week),ARRAY_A),'cve');
  $rows=$wpdb->get_results($wpdb->prepare("SELECT detail,created FROM {$t} WHERE code='BULLETIN_SOURCES' AND created>%d AND detail LIKE %s ORDER BY id LIMIT 1000",$week,'%'.$wpdb->esc_like('"silent"').'%'),ARRAY_A);CDCA_C2_Auto_Error::need(!$wpdb->last_error,'DATABASE_UNAVAILABLE');foreach($rows as $row){$lines=json_decode($row['detail'],true)['sources']??[];if((int)$row['created']<=$now-86400){foreach($lines as &$line){if(isset($line['silent'])){$line['silent']=array_values(array_intersect($line['silent'],$told));}}unset($line);}self::quiet($lines);}
 }
 /** Returns whether one of these lines says that the address is silent about one of the CVEs. */
 public static function quiet(array $journal,string $url='',array $cves=[]):bool {
  $hit=false;foreach($journal as $line){foreach(is_array($line)?($line['silent']??[]):[] as $cve){self::$silent[(string)$line['url']][$cve]=true;if(isset($line['from'])){self::$silent[(string)$line['from']][$cve]=true;}$hit=$hit||in_array($cve,$cves,true)&&in_array($url,[$line['url'],$line['from']??''],true);}}return $hit;
 }
 /** This page was read within the last day and names none of these CVEs: it is not asked again. */
 public static function silent(string $url,array $cves):bool {return $cves!==[]&&!array_diff($cves,array_keys(self::$silent[$url]??[]));}
 /** Bulletins of this CVE at the vendor. $conditional: the addresses only the record of the CVE can open, asked for when there is nothing else. */
 public static function bulletinUrls(string $cve,bool $conditional=false):array {
  global $wpdb;$p=$wpdb->prefix.'cdra_';$rows=$wpdb->get_results($wpdb->prepare("SELECT i.source,i.payload FROM {$p}items i JOIN {$p}cves c ON c.item_id=i.id WHERE c.cve=%s AND i.source IN ('kev','nvd') AND i.active=1 ORDER BY i.id LIMIT 40",$cve),ARRAY_A);$urls=[];
  foreach($rows as $row){$r=json_decode($row['payload'],true,64,JSON_THROW_ON_ERROR);$references=$r['references']??[];if($row['source']==='kev'){$references=array_merge($references,cdca_notes_links($r['cisa_original']['notes']??''));}foreach($references as $url){if(cdca_public_url($url)===null){continue;}try{$entry=CDCA_C2_Story_HTTP::entry($url);if($entry['role']==='vendor_advisory'&&isset($entry['condition'])===$conditional){$address=CDCA_C2_Story_HTTP::official($url,$cve);if(!isset(self::$silent[$address][$cve])&&!isset(self::$silent[$url][$cve])){$urls[$address]=$entry['id'];}}}catch(Throwable $e){}}}
  return $urls;
 }
 /** The address that stands for the vendor's own CVE record when no approved bulletin is listed. */
 public static function recordUrl(string $cve,string $vendor):?string {require_once __DIR__.'/cna.php';if(!CDCA_C2_CNA::known($vendor)){return null;}try{$url=CDCA_C2_CNA::url($cve);CDCA_C2_Story_HTTP::entry($url);return $url;}catch(Throwable $e){return null;}}
}
/** Automatic, provenance-backed aliases and explicit disputed decisions; no worker write interface. */
final class CDCA_C2_Identity_Registry {
 public function __construct(private CDCA_Store $s){}
 public static function schemas(string $p,string $charset):array{return ["CREATE TABLE {$p}identity_registry (
 product_sha256 char(64) NOT NULL,
 vendor varchar(300) NOT NULL,
 product varchar(300) NOT NULL,
 status varchar(24) NOT NULL,
 data longtext NOT NULL,
 revision bigint(20) unsigned NOT NULL,
 updated bigint(20) unsigned NOT NULL,
 PRIMARY KEY  (product_sha256)
) ENGINE=InnoDB $charset;","CREATE TABLE {$p}identity_events (
 id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
 product_sha256 char(64) NOT NULL,
 action varchar(32) NOT NULL,
 actor varchar(64) NOT NULL,
 data longtext NOT NULL,
 created bigint(20) unsigned NOT NULL,
 PRIMARY KEY  (id),
 KEY product_sha256 (product_sha256,created)
) ENGINE=InnoDB $charset;","CREATE TABLE {$p}identity_cases (
 cve varchar(40) NOT NULL,
 input_hash char(64) NOT NULL,
 status varchar(24) NOT NULL,
 selected_identity_sha256 char(64) NOT NULL,
 data longtext NOT NULL,
 revision bigint(20) unsigned NOT NULL,
 updated bigint(20) unsigned NOT NULL,
 PRIMARY KEY  (cve)
) ENGINE=InnoDB $charset;"];
 }
 public function store(array $identity,string $actor='c2-auto-import'):void {
  CDCA_C2_Auto_Error::need($identity['decision']==='resolved','IDENTITY_UNCERTAIN');$target=$identity['target'];CDCA_C2_Vendor::pid($target['vendor'].' '.$target['product']);$db=$this->s->db;$p=$this->s->p;$key=$target['identity_sha256'];$old=$db->get_row($db->prepare("SELECT * FROM {$p}identity_registry WHERE product_sha256=%s FOR UPDATE",$key),ARRAY_A);$data=array_intersect_key($identity,array_flip(['policy','decision','code','target','proofs','aliases','selection']));
  $previous=$old?json_decode($old['data'],true,64,JSON_THROW_ON_ERROR):['proofs'=>[],'aliases'=>[]];$proofs=[];$aliases=[];
  foreach(array_merge($previous['proofs'],$identity['proofs']) as $v){$signature=$v;unset($signature['retrieved_at']);$proofs[cdca_hash($signature)]??=$v;}
  foreach(array_merge($previous['aliases'],$identity['aliases']) as $v){$ak=CDCA_C2_Identity_Policy::norm($v['vendor']).'|'.CDCA_C2_Identity_Policy::norm($v['value']).'|'.$v['candidate_sha256'];$aliases[$ak]??=$v;$origins=[];foreach(array_merge($aliases[$ak]['proofs']??[$aliases[$ak]['proof']],$v['proofs']??[$v['proof']]) as $proof){$signature=$proof;unset($signature['retrieved_at']);$origins[cdca_hash($signature)]??=$proof;}$aliases[$ak]['proofs']=array_slice(array_values($origins),-64);}
  $data['proofs']=array_slice(array_values($proofs),-128);$data['aliases']=array_values($aliases);

  CDCA_C2_Auto_Error::need(count($data['aliases'])<=CDCA_C2_Identity_Policy::policy()['max_aliases_per_product']&&strlen(cdca_json($data))<=200000,'CAPACITY_UNAVAILABLE');if($old&&cdca_json($data)===$old['data']){return;}$row=['vendor'=>$target['vendor'],'product'=>$target['product'],'status'=>'automatic_authoritative','data'=>cdca_json($data),'revision'=>$old?(int)$old['revision']+1:1,'updated'=>$this->s->now()];
  if($old){$ok=$db->update($p.'identity_registry',$row,['product_sha256'=>$key]);}else{$ok=$db->insert($p.'identity_registry',['product_sha256'=>$key]+$row);}CDCA_C2_Auto_Error::need($ok!==false,'DATABASE_UNAVAILABLE');CDCA_C2_Auto_Error::need($db->insert($p.'identity_events',['product_sha256'=>$key,'action'=>'automatic_authoritative','actor'=>$actor,'data'=>cdca_json(['previous'=>$old?json_decode($old['data'],true):null,'current'=>$data,'revision'=>$row['revision']]),'created'=>$this->s->now()])!==false,'DATABASE_UNAVAILABLE');
 }
 public function disputed(array $identity):void {
  $cve=$identity['cve'];$identity=CDCA_C2_Identity_Runtime::conflict($identity);$db=$this->s->db;$p=$this->s->p;$old=$db->get_row($db->prepare("SELECT * FROM {$p}identity_cases WHERE cve=%s FOR UPDATE",$cve),ARRAY_A);if($old&&hash_equals($old['input_hash'],$identity['input_sha256'])){return;}$row=['input_hash'=>$identity['input_sha256'],'status'=>'needs_owner_review','selected_identity_sha256'=>'','data'=>cdca_json($identity),'revision'=>$old?(int)$old['revision']+1:1,'updated'=>$this->s->now()];$ok=$old?$db->update($p.'identity_cases',$row,['cve'=>$cve]):$db->insert($p.'identity_cases',['cve'=>$cve]+$row);CDCA_C2_Auto_Error::need($ok!==false,'DATABASE_UNAVAILABLE');
 }
 public function review(string $cve,int $revision,string $key,string $reason,int $actor):void {
  CDCA_C2_Auto_Error::need(cdca_stage()&&current_user_can('manage_options')&&$actor===get_current_user_id()&&strlen(trim($reason))>=10&&strlen($reason)<=500,'EDITOR_FORBIDDEN');
  $this->s->tx(function()use($cve,$revision,$key,$reason,$actor){$db=$this->s->db;$p=$this->s->p;$old=$db->get_row($db->prepare("SELECT * FROM {$p}identity_cases WHERE cve=%s FOR UPDATE",$cve),ARRAY_A);CDCA_C2_Auto_Error::need($old&&(int)$old['revision']===$revision,'INPUT_CHANGED');$data=json_decode($old['data'],true,64,JSON_THROW_ON_ERROR);$current=CDCA_C2_Identity_Runtime::resolve($cve);CDCA_C2_Auto_Error::need(hash_equals($current['input_sha256'],$old['input_hash'])&&in_array($data['code'],['PRODUCT_IDENTITY_CONFLICT','MULTIPLE_PRODUCTS'],true)&&in_array($key,array_column($data['candidates'],'identity_sha256'),true),'IDENTITY_UNCERTAIN');
   CDCA_C2_Auto_Error::need($db->update($p.'identity_cases',['status'=>'owner_resolved','selected_identity_sha256'=>$key,'revision'=>$revision+1,'updated'=>$this->s->now()],['cve'=>$cve,'revision'=>$revision])===1,'DATABASE_UNAVAILABLE');CDCA_C2_Auto_Error::need($db->insert($p.'identity_events',['product_sha256'=>$key,'action'=>'owner_resolution','actor'=>'user:'.$actor,'data'=>cdca_json(['cve'=>$cve,'input_sha256'=>$old['input_hash'],'reason'=>cdca_evidence_text($reason,500),'previous'=>$data,'revision'=>$revision+1]),'created'=>$this->s->now()])!==false,'DATABASE_UNAVAILABLE');
  });
 }
 public function approved():array{return $this->s->db->get_results("SELECT product_sha256,vendor,product,status,data,revision FROM {$this->s->p}identity_registry ORDER BY updated DESC LIMIT 50",ARRAY_A);}
}
