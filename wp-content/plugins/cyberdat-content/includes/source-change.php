<?php
/**
 * What happened to the source of an article since it was written (owner 31.12). NVD and CISA complete a fresh record for days, so the
 * fingerprint of cdca_research_current() changes on nearly every article. That alone decides nothing any more:
 *
 *  refused    the record is out of Research, the CVE is withdrawn, or the article says CISA KEV and the CVE is not listed any longer
 *  changed    something a reader would see is different: score, CWE, versions, due date of CISA, a new bulletin, the description
 *  technical  priority, dates, metadata, more records, another order
 *  same       nothing at all
 *
 * The frozen material of the article is compared with the records of today. Only official records are read, nothing is fetched or written.
 */
defined('ABSPATH') || exit;
/** An approval that may not happen; the message is a sentence for the owner. */
class CDCA_Source_Refused extends CDCA_Error {}
final class CDCA_Source_Change {
 private const OFFICIAL=['nvd','kev','msrc','cisa-advisories','cert-eu','cisco-advisories'];
 private const ROWS=5;
 private const NONE='не было';
 private const EMPTY='в NVD не было';

 // ---- the frozen material
 private static function table(CDCA_Store $s,string $name): bool {return $s->db->get_var($s->db->prepare('SHOW TABLES LIKE %s',$s->db->esc_like($s->p.$name)))===$s->p.$name;}
 private static function rows(CDCA_Store $s,string $sql): array {$r=$s->db->get_results($sql,ARRAY_A);cdca_need(!$s->db->last_error,'content_database');return $r?:[];}
 /** The snapshot this version was written from, never a later one; without a version the one the worker gets. */
 private static function snapshot(CDCA_Store $s,array $job,?array $version): ?array {
  if(!self::table($s,'c2_snapshots')){return null;}$id=(int)$job['id'];
  if($version===null){return self::rows($s,$s->db->prepare("SELECT n.* FROM {$s->p}c2_jobs m JOIN {$s->p}c2_snapshots n ON n.job_id=m.job_id AND n.revision=m.snapshot_revision WHERE m.job_id=%d",$id))[0]??null;}
  $hash=json_decode($version['quality'],true)['input_sha256']??'';if(!is_string($hash)||$hash===''){return null;}
  $row=self::rows($s,$s->db->prepare("SELECT * FROM {$s->p}c2_snapshots WHERE job_id=%d AND input_hash=%s ORDER BY revision DESC LIMIT 1",$id,$hash))[0]??null;
  return $row??(self::table($s,'c2_variants')?(self::rows($s,$s->db->prepare("SELECT n.* FROM {$s->p}c2_variants v JOIN {$s->p}c2_snapshots n ON n.job_id=v.job_id AND n.revision=v.snapshot_revision WHERE v.job_id=%d AND v.input_hash=%s ORDER BY n.revision DESC LIMIT 1",$id,$hash))[0]??null):null);
 }
 /** @return array{evidence:array,input:array,at:int,cves:list<string>,kev:list<string>} */
 private static function material(array $job,?array $snapshot): array {
  $input=[];$evidence=null;$at=(int)$job['created'];
  if($snapshot!==null){
   $at=(int)($snapshot['created']??$at);$input=json_decode($snapshot['input_json'],true)['evidence_snapshot']??[];$private=json_decode($snapshot['legacy_brief'],true)?:[];
   unset($private['c2_scope_audit'],$private['__c2_isolated_fixture']);if(isset($private['evidence'])&&hash_equals((string)$snapshot['brief_hash'],cdca_hash($private))){$evidence=$private['evidence'];}
  }
  $evidence??=json_decode($job['brief'],true,64,JSON_THROW_ON_ERROR)['evidence']??[];$scope=$input['scope']['target']??null;
  $cves=isset($input['bulletin_group'])?$input['bulletin_group']['cves']:($scope!==null?array_filter([$scope['cve']??null]):($evidence['cves']??[]));$kev=[];
  foreach($evidence['sources']??[] as $x){if(($x['source']??'')==='kev'&&($x['active']??true)){$kev=array_merge($kev,$x['cves']??[]);}}
  foreach($input['sources']??[] as $x){if(($x['role']??'')==='cisa_kev'&&preg_match('/CVE-\d{4}-\d{4,}/',(string)($x['url']??''),$m)){$kev[]=$m[0];}}
  $cves=array_values(array_unique($cves));sort($cves);return ['evidence'=>$evidence,'input'=>$input,'at'=>$at,'cves'=>$cves,'kev'=>array_values(array_intersect($cves,$kev))];
 }

 // ---- the records of today
 /** @return array<int,array> id => record, the official ones about these CVEs and those the article was written from */
 private static function records(CDCA_Store $s,array $material): array {
  $p=$s->db->prefix.'cdra_';$in=static fn(array $v,string $f)=>implode(',',array_fill(0,count($v),$f));$out=[];$sql=[];
  if($material['cves']){$sql[]=$s->db->prepare("SELECT DISTINCT i.* FROM {$p}items i JOIN {$p}cves c ON c.item_id=i.id WHERE c.cve IN (".$in($material['cves'],'%s').") AND i.source IN (".$in(self::OFFICIAL,'%s').') ORDER BY i.id LIMIT 200',...$material['cves'],...self::OFFICIAL);}
  $ids=array_values(array_unique(array_filter(array_map('intval',array_column($material['evidence']['sources']??[],'research_item_id')))));
  if($ids){$sql[]=$s->db->prepare("SELECT i.* FROM {$p}items i WHERE i.id IN (".$in($ids,'%d').') ORDER BY i.id',...$ids);}
  foreach($sql as $q){foreach(self::rows($s,$q) as $r){$out[(int)$r['id']]=$r;}}ksort($out);return $out;
 }
 private static function listed(array $record): bool {return $record['source']==='kev'&&(int)$record['active']===1&&(int)$record['kev_confirmed']===1;}
 private static function cves(array $record): array {return json_decode($record['payload'],true)['cve_ids']??[];}

 // ---- the only reasons to refuse
 /** An empty answer: no reason. Otherwise the reason in words. */
 private static function reason(CDCA_Store $s,array $job,array $material,array $records): string {
  $p=$s->db->prefix.'cdra_';$ids=[(int)$job['research_item']];if(self::table($s,'c2_import_members')){$ids=array_merge($ids,array_map('intval',array_column(self::rows($s,$s->db->prepare("SELECT research_item FROM {$s->p}c2_import_members WHERE job_id=%d ORDER BY research_item",$job['id'])),'research_item')));}
  $ids=array_values(array_unique($ids));$state=[];foreach(self::rows($s,$s->db->prepare("SELECT id,source,active,editorial_status FROM {$p}items WHERE id IN (".implode(',',array_fill(0,count($ids),'%d')).')',...$ids)) as $r){$state[(int)$r['id']]=$r;}
  foreach($ids as $id){$status=$state[$id]['editorial_status']??null;if($status==='rejected'){return "Запись №$id в Research отклонена.";}if($status==='archived'){return "Запись №$id в Research перенесена в архив.";}}
  foreach($material['cves'] as $cve){foreach($records as $r){if($r['source']==='nvd'&&in_array($cve,self::cves($r),true)&&(json_decode($r['payload'],true)['vuln_status']??'')==='Rejected'){return "$cve отозвана: в NVD у неё статус Rejected.";}}}
  foreach($material['kev'] as $cve){if(!array_filter($records,static fn($r)=>self::listed($r)&&in_array($cve,self::cves($r),true))){return "$cve больше нет в каталоге CISA KEV, а статья называет её эксплуатируемой по данным CISA.";}}
  foreach($ids as $id){if(!isset($state[$id])||(int)$state[$id]['active']!==1){return "Запись №$id снята из Research.";}}
  return '';
 }
 /** Tests of the queue, AI News and investigations have rules of their own. */
 private static function other(array $job): ?string {
  if((int)$job['is_test']||class_exists('CDCA_AI_Store',false)&&$job['template']===CDCA_AI_Store::TEMPLATE){return '';}
  if(class_exists('CDCA_C2_Investigation_Import',false)&&CDCA_C2_Investigation_Import::registered($job)!==null){return CDCA_C2_Investigation_Import::current($job)?'':'Издатель этого расследования больше не в списке источников.';}
  return null;
 }

 // ---- what a reader would see
 private static function plain(string $v): string {return trim(preg_replace('/[^\p{L}\p{N}.]+/u',' ',mb_strtolower($v)));}
 private static function address(string $url): string {return preg_replace('~^https?://(?:www\.)?|[#].*$|/+$~i','',$url);}
 /** Everything the frozen material says about this CVE; about the only one, everything it says. */
 private static function said(array $material,?string $cve): string {
  $one=count($material['cves'])<2;$out=[];
  foreach($material['evidence']['sources']??[] as $x){if($one||($x['cves']??[])===[$cve]){$out[]=($x['title']??'').' '.($x['summary']??'');}}
  foreach($material['input']['sources']??[] as $x){$own=$one||str_contains((string)($x['url']??''),(string)$cve);foreach($x['fragments']??[] as $f){if($own||str_contains($f['text'],(string)$cve)){$out[]=$f['text'];}}}
  foreach($material['input']['article_support']['affected_rows']??[] as $r){if($one){$out[]=$r['vulnerable'].' '.$r['fixed'];}}
  return implode("\n",$out);
 }
 private static function score(?array $a): string {return is_numeric($a['score']??null)?number_format((float)$a['score'],1,'.','').(isset($a['version'])?' (CVSS '.$a['version'].')':''):'';}
 private static function some(array $v): string {$n=count($v);return implode(', ',array_slice($v,0,4)).($n>4?' и ещё '.($n-4):'');}
 /** The part of a text that differs, with a few words before it. */
 private static function part(string $a,string $b): array {
  $x=preg_split('/\s+/u',trim($a));$y=preg_split('/\s+/u',trim($b));$i=0;while(isset($x[$i],$y[$i])&&$x[$i]===$y[$i]){++$i;}$from=$i>8?$i-4:0;
  $cut=static function(array $w)use($from): string {$t=($from?'… ':'').implode(' ',array_slice($w,$from));return mb_strlen($t)>220?rtrim(mb_substr($t,0,219)).'…':$t;};return [$cut($x),$cut($y)];
 }
 /** Rows of the note, the important kinds first. @return list<array{what:string,cve:?string,was:string,now:string,url:string}> */
 private static function differences(array $material,array $records): array {
  $frozen=[];foreach($material['evidence']['sources']??[] as $x){$frozen[(int)($x['research_item_id']??0)]=$x;}$known=[];$groups=['score'=>[],'cwe'=>[],'versions'=>[],'due'=>[],'bulletin'=>[],'text'=>[]];
  foreach($material['evidence']['sources']??[] as $x){foreach(array_merge([$x['url']??'',$x['canonical_url']??'',$x['original_url']??''],$x['references']??[],$x['notes_links']??[]) as $u){if($u){$known[self::address($u)]=true;}}}
  foreach($material['input']['sources']??[] as $x){foreach([$x['url']??'',$x['vendor_bulletin']['final_url']??''] as $u){if($u){$known[self::address($u)]=true;}}}foreach($material['input']['reference_links']??[] as $x){$known[self::address($x['url']??'')]=true;}
  $add=static function(string $group,string $what,?string $cve,string $was,string $now,string $url)use(&$groups): void {$groups[$group][]=['what'=>$what,'cve'=>$cve,'was'=>$was,'now'=>$now,'url'=>$url];};
  $texts=[];$weak=[];
  foreach($records as $id=>$record){
   try{$now=cdca_source_record($record,1);}catch(Throwable $e){continue;}/* a record that cannot be read tells nothing new */$old=$frozen[$id]??null;$source=$record['source'];if($source!=='kev'&&(int)$record['active']!==1){continue;}
   // Known already when the material was frozen and left out of it for a reason: no news.
   $seen=is_numeric($record['first_seen'])?(int)$record['first_seen']:(int)strtotime($record['first_seen'].' UTC');if($old===null&&$seen<=$material['at']){continue;}
   $about=array_values(array_intersect($material['cves'],$now['cves']??[]));$cve=count($about)===1&&count($now['cves'])===1?$about[0]:null;$said=$texts[$cve??'']??=self::said($material,$cve);$url=$now['url'];
   if($source==='kev'&&!self::listed($record)){continue;}
   if($cve!==null&&$source==='nvd'){
    $a=self::score($old['cvss']??null);$b=self::score($now['cvss']??null);
    if($a!==$b){preg_match_all('/CVSS(?:[^\d\n]{0,24}[234]\.\d)?[^\d\n]{0,24}(10(?:\.0)?|\d(?:\.\d)?)(?![\d.]*\d)/iu',$said,$m);
     if($a!==''||!in_array((float)$now['cvss']['score'],array_map('floatval',$m[1]),true)){$add('score','Балл CVSS',$cve,$a===''?self::EMPTY:$a,$b===''?'снят':$b,$url);}}
    if($old===null||array_key_exists('nvd_versions',$old)){
     $a=$old['nvd_versions']['list']??[];$b=$now['nvd_versions']['list']??[];$whole=($old['nvd_versions']['sha256']??'')!==($now['nvd_versions']['sha256']??'');
     if($whole&&!$a){preg_match_all('/\d+(?:\.\w+)+/',implode(' ',$b),$m);$plain=' '.preg_replace('/[^\w.]+/u',' ',$said).' ';$whole=$b&&(!$m[0]||(bool)array_filter($m[0],static fn($v)=>!preg_match('/(?<![\w.])v?'.preg_quote($v,'/').'\.?(?![\w.]*\w)/',$plain)));}
     if($whole){$rows=array_map(static fn($r)=>$r['vulnerable'].($r['fixed']!==''?', исправлено в '.$r['fixed']:''),count($material['cves'])<2?($material['input']['article_support']['affected_rows']??[]):[]);
      $gone=array_values(array_diff($a,$b));$new=array_values(array_diff($b,$a));$add('versions','Затронутые версии',$cve,$a?self::some(array_map([self::class,'range'],$gone?:$a)):($rows?self::some($rows):self::EMPTY),$b?self::some(array_map([self::class,'range'],$new?:$b)):'сняты',$url);}
    }
   }
   if($cve!==null&&in_array($source,['nvd','kev'],true)){$weak[$cve]['was']=array_merge($weak[$cve]['was']??[],$old['cwe']??[]);$weak[$cve]['now']=array_merge($weak[$cve]['now']??[],$now['cwe']??[]);if(($old['cwe']??[])!==($now['cwe']??[])){$weak[$cve]['url']=$url;}}
   if($cve!==null&&$source==='kev'){$a=$old['cisa_original']['dueDate']??'';$b=$now['cisa_original']['dueDate']??'';if($a!==$b){$add('due','Срок CISA',$cve,$a!==''?$a:($old===null?'не было в каталоге KEV':self::NONE),$b!==''?$b:'снят',$url);}}
   if($source!=='kev'||$old!==null){$a=(string)($old['summary']??'');$b=(string)($now['summary']??'');if($b!==''&&self::plain($a)!==self::plain($b)&&!str_contains(self::plain($said),self::plain($b))){[$x,$y]=self::part($a,$b);$add('text','Описание',$cve,$a===''?self::NONE:$x,$y,$url);}}
   if($old===null&&!in_array($source,['nvd','kev'],true)&&!isset($known[self::address($url)])){$known[self::address($url)]=true;$add('bulletin',self::kind($url),$cve,self::NONE,(string)($now['title']??$url),$url);}
   if($cve!==null&&in_array($source,['nvd','kev'],true)&&class_exists('CDCA_C2_Story_HTTP')){foreach(array_merge($now['references']??[],$now['notes_links']??[]) as $u){if(isset($known[self::address($u)])){continue;}$known[self::address($u)]=true;
    try{$entry=CDCA_C2_Story_HTTP::entry($u);if($entry['role']!=='vendor_advisory'||isset($entry['condition'])){continue;}$own=self::address(CDCA_C2_Story_HTTP::official($u,$cve));if($own!==self::address($u)&&isset($known[$own])){continue;}$known[$own]=true;}catch(Exception $e){continue;}/* not a site of a vendor */$add('bulletin',self::kind($u),$cve,self::NONE,$u,$u);}}
  }
  foreach($weak as $cve=>$w){$was=array_values(array_unique($w['was']));$now=array_values(array_unique($w['now']));sort($was);sort($now);if($was===$now||!isset($w['url'])){continue;}
   preg_match_all('/CWE-\d+/',$texts[$cve]??'',$m);if(!array_diff($was,$now)&&!array_diff($now,$was,$m[0])){continue;}$add('cwe','CWE',(string)$cve,$was?implode(', ',$was):self::NONE,$now?implode(', ',$now):'снят',$w['url']);}
  if(count($material['cves'])<2){foreach($groups as &$g){foreach($g as &$r){$r['cve']=null;}unset($r);}unset($g);}
  // One of every kind before the second of any: five rows are shown.
  $out=[];for($i=0;array_filter($groups,static fn($g)=>isset($g[$i]));$i++){foreach($groups as $g){if(isset($g[$i])){$out[]=$g[$i];}}}return $out;
 }
 /** CISA tells in its alerts what it did ("Adds Three Known Exploited Vulnerabilities"); only its numbered advisories are bulletins about a product. */
 private static function kind(string $url): string {
  $host=strtolower((string)parse_url($url,PHP_URL_HOST));$cisa=$host==='cisa.gov'||str_ends_with($host,'.cisa.gov');
  return $cisa&&!preg_match('~/(?:ics(?:-medical)?-advisories/ics|cybersecurity-advisories/aa)~i',(string)parse_url($url,PHP_URL_PATH))?'Объявление CISA':'Новый бюллетень';
 }
 /** "drupal [10.3.0, 10.3.5)" of the record, in words. */
 private static function range(string $v): string {
  if(!preg_match('/^(.*) (\*|=.*|([\[(])([^,]*), ([^,]*)([\])]))$/D',$v,$m)){return $v;}if($m[2]==='*'){return $m[1].': все версии';}if(!isset($m[3])){return $m[1].' '.substr($m[2],1);}
  return $m[1].($m[4]!==''?($m[3]==='['?' от ':' после ').$m[4]:'').($m[5]!==''?' до '.$m[5].($m[6]===']'?' включительно':' (не включая)'):'');
 }

 // ---- answers
 /** For one saved version, or for the material the worker gets. Reasons to refuse and, when $rows, the differences. @return array{refused:string,rows:list<array>} */
 public static function look(CDCA_Store $s,array $job,?array $version=null,bool $rows=true): array {
  $other=self::other($job);if($other!==null){return ['refused'=>$other,'rows'=>[]];}
  $material=self::material($job,self::snapshot($s,$job,$version));$records=self::records($s,$material);$refused=self::reason($s,$job,$material,$records);return ['refused'=>$refused,'rows'=>$rows?self::differences($material,$records):[]];
 }
 /** One word for the queue: same, technical, changed, refused. $snapshot: the row of the input, when the caller has it. */
 public static function state(CDCA_Store $s,array $job,?array $snapshot=null): string {
  $other=self::other($job);if($other!==null){return $other===''?'same':'refused';}
  $material=self::material($job,$snapshot??self::snapshot($s,$job,null));$records=self::records($s,$material);if(self::reason($s,$job,$material,$records)!==''){return 'refused';}
  return cdca_research_current($job)?'same':(self::differences($material,$records)?'changed':'technical');
 }
 /** What the material and the records of today differ in, as one value: a collection that failed is not begun again for the same difference. */
 public static function mark(CDCA_Store $s,array $job): string {return cdca_hash(self::look($s,$job)['rows']);}
 /** Inside the transaction of the approval. */
 public static function approve(CDCA_Store $s,array $job): void {
  $version=$s->db->get_row($s->db->prepare("SELECT quality FROM {$s->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1",$job['id']),ARRAY_A);cdca_need(!$s->db->last_error,'content_database');
  $why=self::look($s,$job,$version?:null,false)['refused'];if($why!==''){throw new CDCA_Source_Refused($why);}
 }
 /** Above the decision: why it cannot be approved, or what is new at the source. */
 public static function note(array $look): string {
  if($look['refused']!==''){return '<div class="cdca-source-note is-refused" role="alert"><p><strong>'.esc_html('Утвердить статью нельзя. ').'</strong>'.esc_html($look['refused']).'</p></div>';}
  if(!$look['rows']){return '';}$rows=$look['rows'];$more=count($rows)-self::ROWS;$out='<div class="cdca-source-note" role="note"><p><strong>После написания источник обновился</strong></p><ul>';
  foreach(array_slice($rows,0,self::ROWS) as $r){$link=cdca_public_url($r['url']);
   $out.='<li><span class="cdca-source-what">'.esc_html($r['what'].($r['cve']!==null?', '.$r['cve']:'').': ').'</span><del>'.esc_html($r['was']).'</del> <span aria-label="стало">→</span> <ins>'.esc_html($r['now']).'</ins>'.($link!==null?' <a href="'.esc_url($link).'" target="_blank" rel="noopener noreferrer">Открыть источник</a>':'').'</li>';}
  return $out.'</ul>'.($more>0?'<p>'.esc_html('Других изменений: '.$more.'.').'</p>':'').'<p class="cdca-source-end">Текст статьи не менялся. Утвердить её это не мешает.</p></div>';
 }
}
