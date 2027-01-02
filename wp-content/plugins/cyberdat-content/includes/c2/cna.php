<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
require_once __DIR__.'/identity-policy.php';require_once __DIR__.'/story-rules.php';
/**
 * Records of the CVE Program, container of the assigning CNA only (c2-cna-records/1). A record is a statement of the vendor
 * only when the CNA is the vendor itself, matched by its orgId. Pure: no HTTP. Every passage is a literal field value; the
 * version lines are the fields version / lessThan / lessThanOrEqual written out (template cna-affected/1).
 */
final class CDCA_C2_CNA {
 public const POLICY='c2-cna-record/1';public const ENTRY='cve-program';
 private const MAX_ROWS=40;private const MAX_LINES=60;
 private const NONE=['','0','unspecified','n/a','-','*','all','any'];
 private static function need(bool $ok,string $code='EVIDENCE_INSUFFICIENT'):void {CDCA_C2_Error::need($ok,$code);}
 public static function table():array {return CDCA_C2_Identity_Policy::data('cna-owners');}
 /** The release numbers of a text; "6.4.2" beside "6.4.2.8" is a branch. */
 public static function numbers(string $text):array {preg_match_all('~(?<![\w.])[0-9]+(?:\.[0-9]+)+(?![\w]|\.[0-9])~u',$text,$m);return array_values(array_filter($m[0],static fn($v)=>!array_filter($m[0],static fn($w)=>str_starts_with($w,$v.'.'))));}
 public static function url(string $cve):string {self::need(preg_match('~^CVE-([0-9]{4})-([0-9]+)([0-9]{3})$~D',$cve,$m)===1);return 'https://'.self::table()['record']['host']."/CVEProject/cvelistV5/main/cves/$m[1]/$m[2]xxx/$cve.json";}
 public static function cve(string $url):?string {return preg_match('~/(CVE-[0-9]{4}-[0-9]{4,})\.json$~D',$url,$m)===1&&$url===self::url($m[1])?$m[1]:null;}
 /** The owner row of a CNA when it belongs to this vendor. */
 public static function owner(string $org,string $vendor):?array {$v=CDCA_C2_Identity_Policy::norm($vendor);foreach(self::table()['owners'] as $o){if($o['org_id']===$org&&in_array($v,array_map([CDCA_C2_Identity_Policy::class,'norm'],$o['vendor_names']),true)){return $o;}}return null;}
 public static function known(string $vendor):bool {$v=CDCA_C2_Identity_Policy::norm($vendor);foreach(self::table()['owners'] as $o){if(in_array($v,array_map([CDCA_C2_Identity_Policy::class,'norm'],$o['vendor_names']),true)){return true;}}return false;}
 /** The worker checks a vendor record against its own copy of the table; a row it does not know yet orders no article. The owner names it in the option once the worker is updated. */
 public static function waits(string $org):bool {foreach(self::table()['owners'] as $o){if($o['org_id']===$org&&($o['waits_for_worker']??false)){return !in_array($o['independence_group'],self::ready(),true);}}return false;}
 /** The same question before anything is asked for: the vendor's own record would be the bulletin of this topic. */
 public static function waitsFor(?array $group,string $vendor):bool {$k=CDCA_C2_Identity_Policy::norm($vendor);if($group===null||self::cve($group['bulletin_url'])===null){return false;}foreach(self::table()['owners'] as $o){if(in_array($k,array_map([CDCA_C2_Identity_Policy::class,'norm'],$o['vendor_names']),true)){return self::waits($o['org_id']);}}return false;}
 public static function ready():array {$v=function_exists('get_option')?get_option('cdca_c2_cna_ready',''):'';return is_string($v)?array_values(array_filter(array_map('trim',explode(',',$v)))):[];}
 /**
  * What the record of any CNA may be asked for: which products it lists and which of these addresses it links. It confirms a name and
  * opens a conditional address of the registry. It is no source of a story and no statement of the vendor (extract() is).
  */
 public static function listed(array $doc,string $cve,array $links):array {
  self::need(($doc['dataType']??'')==='CVE_RECORD'&&($doc['cveMetadata']['cveId']??'')===$cve&&($doc['cveMetadata']['state']??'')==='PUBLISHED'&&is_array($doc['containers']['cna']??null));$c=$doc['containers']['cna'];
  $org=$c['providerMetadata']['orgId']??null;self::need(is_string($org)&&strtolower($org)===strtolower((string)($doc['cveMetadata']['assignerOrgId']??$org)),'SOURCE_ORIGIN_INVALID');$affected=[];
  foreach($c['affected']??[] as $a){if(!is_array($a)||!is_string($a['product']??null)){continue;}$v=self::flat(is_string($a['vendor']??null)?$a['vendor']:'');$n=self::flat($a['product']);if(in_array(mb_strtolower($n),self::NONE,true)||mb_strlen($n)>200||mb_strlen($v)>200){continue;}$affected[$v."\0".$n]=[$v,$n];if(count($affected)>=200){break;}}
  self::need((bool)$affected);$linked=[];foreach($c['references']??[] as $r){if(is_array($r)&&is_string($r['url']??null)&&in_array($r['url'],$links,true)){$linked[]=$r['url'];}}
  return ['cve'=>$cve,'org_id'=>strtolower($org),'affected'=>array_values($affected),'links'=>array_values(array_unique($linked))];
 }
 /** May this address be used for this CVE? Only an entry with a condition asks; $record is listed() of the CVE. */
 public static function permits(array $entry,string $url,?array $record):bool {
  $c=$entry['condition']??null;if($c===null){return true;}if($record===null||!in_array($record['org_id'],$c['cna_org_ids'],true)||!in_array($url,$record['links'],true)){return false;}if(!$c['affected_is_path']){return true;}
  $path=array_map('mb_strtolower',array_slice(explode('/',(string)parse_url($url,PHP_URL_PATH)),1,2));foreach($record['affected'] as [$v,$p]){if([mb_strtolower($v),mb_strtolower($p)]===$path){return true;}}return false;
 }
 private static function flat(string $s):string {return trim(preg_replace('/\s+/u',' ',$s));}
 /** The value fields are plain text: "<detail>" is a word of the vendor, not markup, and is never removed. */
 private static function plain(mixed $s):string {self::need(is_string($s));return html_entity_decode($s,ENT_QUOTES|ENT_HTML5,'UTF-8');}
 /** Debug output of a program (kernel stack traces, registers, hex dumps) describes nothing for a reader. */
 public static function debug(string $line):bool {return preg_match('~\+0x[0-9a-f]+/0x[0-9a-f]+|^\s*(?:\[[0-9]+\]:?|</?(?:TASK|IRQ|NMI|SOFTIRQ)>|Call Trace:?|Modules linked in:|---\[ end trace|---truncated---)\s*|\b(?:R[A-DS][XIP]|R[0-9]{1,2}|RIP|RSP|EFLAGS|CR[0-4]|FS|GS|ORIG_RAX|Code):\s*(?:[0-9a-f]{2,}\b|0x)|\bBUG: (?:KASAN|KMSAN|unable to handle)|^\s*(?:Read|Write) of size [0-9]+ at addr\b|\bCPU: [0-9]+ (?:UID: [0-9]+ )?PID: [0-9]+|^\s*\S+ [\w./-]+\.[ch]:[0-9]+(?:\s+\[inline\])?\s*$|^\s*(?:[0-9a-f]{2} ){8,}~iu',$line)===1;}
 private static function withoutDebug(string $s):string {return implode("\n",array_filter(explode("\n",str_replace("\r",'',$s)),static fn($l)=>!self::debug($l)));}
 /** One sentence per line, so that one number nobody can type costs its sentence and not the statement. */
 private static function lines(string $s):string {$out=[];foreach(preg_split('/\R\s*\R/u',str_replace("\r",'',$s)) as $p){foreach(preg_split('~(?<=[.!?])\s+(?=[\p{Lu}("\'])~u',self::flat($p)) as $line){if($line!==''&&!preg_match('~^\(.*\)$~u',$line)){$out[]=$line;}}}return implode("\n",$out);}
 private static function english(array $rows,string $path):array {$out=[];foreach($rows as $i=>$r){if(is_array($r)&&preg_match('/^en\b/i',(string)($r['lang']??''))&&is_string($r['value']??null)&&trim($r['value'])!==''){$out["$path/$i/value"]=$r['value'];}}return $out;}
 private static function branch(string $v):?array {return preg_match('~^[vV]?([0-9]+)\.([0-9]+)~',$v,$m)?[(int)$m[1],(int)$m[2]]:null;}
 /** A release number without a suffix: "11.0.0-M12" is not 11.0.0. */
 public static function release(string $v):bool {return preg_match('~^[vV]?[0-9]+(?:\.[0-9]+)+$~D',$v)===1;}
 /** A release as the vendor writes it: "14.1-73.37 FIPS", "22.7R2.14", also "upcoming 7.2.10". No list, no sentence. */
 private static function named(string $v):bool {return mb_strlen($v)<=40&&preg_match('~^(?:upcoming )?[A-Za-z]?[0-9]+(?:\.[0-9]+)*[A-Za-z0-9.-]*(?: (?:FIPS|NDcPP|and|Patch [0-9]+|SP[0-9]+|HF[0-9]+))*$~D',$v)===1&&!preg_match('~-M[0-9]|alpha|beta|-?rc[0-9]?~i',$v)||preg_match('~^[A-Z][a-z]+(?: (?:Patch|Hot ?Fix|HF|SP|Update|Release) [0-9]+[a-z]?)+$~D',$v)===1;}
 /** The smallest release of the same branch beyond the last affected one, from a sentence that names no affected release of that branch. */
 private static function later(string $last,string $text):?string {
  $b=self::branch($last);if($b===null||!self::release($last)){return null;}$best=null;$soon=false;
  foreach(preg_split('~(?<=[.!?])\s+(?=[\p{Lu}])|\n~u',$text) as $sentence){preg_match_all('~(?<![\w.])[0-9]+(?:\.[0-9]+)+(?![\w+-]|\.[0-9])~u',$sentence,$m);$mine=array_filter($m[0],static fn($v)=>self::branch($v)===$b);if(array_filter($mine,static fn($v)=>version_compare($v,$last,'<='))){continue;}
   // "1.0 through 1.4.2", "before 1.4.2", "1.4.2 and earlier" name affected releases.
   if(preg_match('~[0-9]\s*(?:through|thru|to|until|-|–)\s*[vV]?[0-9]+\.|\b(?:before|prior to|earlier than|up to|through|until|below)\s+(?:version\s+)?[vV]?[0-9]|[0-9]\s+(?:and|or)\s+(?:earlier|prior|below|older|lower)\b~iu',$sentence)){continue;}
   foreach($mine as $v){if($best===null||version_compare($v,$best,'<')){$best=$v;$soon=CDCA_C2_Story_Rules::upcoming($sentence);}}}return $best!==null&&$soon?'upcoming '.$best:$best;
 }
 /** The later release the vendor tells users to install: "before 6.1.5" is affected, but "upgrade to 6.1.6 or later". Null when the vendor also names the bound itself as fixed. */
 private static function recommended(string $less,string $text):?string {
  if(!self::release($less)){return null;}$says=array_filter(preg_split('~(?<=[.!?])\s+(?=[\p{Lu}])|\n~u',$text),static fn($x)=>preg_match('~\b(?:upgrade|update|install|recommended|fixed in|fixes)\b~iu',$x)===1&&!str_contains($x,'CVE-'));
  foreach($says as $x){if(preg_match('~(?<![\w.])'.preg_quote($less,'~').'(?![\w]|\.[0-9])~u',$x)&&!preg_match('~\b(?:before|prior to|earlier than|through|below)\s+(?:version\s+)?[vV]?'.preg_quote($less,'~').'~iu',$x)){return null;}}return self::later($less,implode("\n",$says));
 }
 /** A second CVE number the vendor gives the same flaw, and the releases listed under it (story-rules.json same_vulnerability). */
 private static function same(string $text,string $cve):?array {
  if(preg_match('~'.CDCA_C2_Story_Rules::data()['same_vulnerability']['pattern'].'~iu',$text,$m)!==1||strtoupper($m[1])===$cve){return null;}preg_match_all('~(?<![\w.])[0-9]+(?:\.[0-9]+)+(?![\w+-]|\.[0-9])~u',$m[2],$v);$v=array_slice(array_values(array_unique($v[0])),0,6);return $v?['cve'=>strtoupper($m[1]),'releases'=>$v]:null;
 }
 /** What the attack needs, from the first CVSS vector of the record (template cna-cvss/1): [text, path] or null. */
 private static function conditions(array $metrics):?array {
  $c=CDCA_C2_Story_Rules::data()['conditions']['source'];foreach($metrics as $i=>$m){foreach(['cvssV4_0','cvssV3_1','cvssV3_0'] as $k){$v=is_array($m)?($m[$k]['vectorString']??null):null;if(!is_string($v)||!preg_match('~/AV:([NALP])/~',$v,$a)||!preg_match('~/PR:([NLH])/~',$v,$p)||!preg_match('~/UI:([NRPA])(?:/|$)~',$v,$u)){continue;}
   return [implode(' ',[$c['AV'][$a[1]],$c['PR'][$p[1]],$c['UI'][$u[1]==='N'?'N':'R']]),"/containers/cna/metrics/$i/$k/vectorString"];}}return null;
 }
 /** [component, affected range, fixed release or null] of every affected entry, in record order. */
 private static function ranges(array $affected,string $solutions,string $description,array $also):array {
  $out=[];foreach($affected as $i=>$a){if(!is_array($a)){continue;}$component=self::flat((string)($a['product']??''));if($component===''||mb_strlen($component)>200){continue;}$default=$a['defaultStatus']??'unknown';$free=[];
   foreach($a['versions']??[] as $v){if(($v['status']??'')==='unaffected'&&is_string($v['version']??null)){$free[]=$v['version'];}foreach($v['changes']??[] as $c){if(($c['status']??'')==='unaffected'){$free[]=(string)($c['at']??'');}}}
   // "Affected since 3.9, but not 5.10.257 up to 5.10.*": every maintained branch has its own first release with the fix.
   $branches=$default==='affected'?self::branches($a['versions']??[]):[];
   if($branches){foreach($branches as [$b,$fixed,$j]){$out["$component\0$b"]=['component'=>$component,'vulnerable'=>"$b before $fixed",'fixed'=>$fixed,'path'=>"/containers/cna/affected/$i/versions/$j"];}continue;}
   $n=0;foreach($a['versions']??[] as $j=>$v){if(($v['status']??'')!=='affected'){continue;}$v=self::closed($v);$from=self::flat((string)($v['version']??''));$less=self::flat((string)($v['lessThan']??''));$last=self::flat((string)($v['lessThanOrEqual']??''));$fixed=null;
    if($less===''&&$last===''&&preg_match('~^(?:>=?\s*([^\s,]+)\s*,\s*)?<\s*([^\s,=]+)$~',$from,$m)){$from=$m[1];$less=$m[2];}
    // A bound that is no release (an address, a word) leaves the range open: no line and no table, never a made-up version.
    if(array_filter([$from,$less,$last],static fn($x)=>str_contains($x,'://'))||preg_match('~^[^0-9*]+$~',$less.$last)){$out["$component\0open"]=['component'=>$component,'vulnerable'=>null,'fixed'=>null,'open'=>(string)preg_replace('~^https?://~','',array_values(array_filter([$less,$last],static fn($x)=>preg_match('~^https?://[\w./-]{4,100}$~D',$x)===1))[0]??''),'path'=>"/containers/cna/affected/$i/versions/$j"];continue;}
    // A commit id names a change, not a release a reader can install.
    if(($v['versionType']??'')==='git'||preg_match('~^[0-9a-f]{40}$~D',$less.$last)){$out["$component\0git"]=['component'=>$component,'vulnerable'=>null,'fixed'=>null,'path'=>"/containers/cna/affected/$i",'commits'=>($out["$component\0git"]['commits']??0)+($less!==''?1:0)];continue;}
    $start=in_array(mb_strtolower($from),self::NONE,true)?'':$from;
    if($less!==''&&!str_contains($less,'*')){$range=($start!==''&&$start!==$less?$start.' ':'').'before '.$less;if($default!=='affected'||in_array($less,$free,true)){$fixed=self::recommended($less,$solutions."\n".$description)??$less;}if(in_array($less,$also,true)){$range=($start!==''?$start.' ':'').'through '.$less;if($fixed===$less){$fixed=null;}}}
    elseif($last!==''&&!str_contains($last,'*')){$range=($start!==''?$start.' ':'').'through '.$last;$fixed=self::later($last,$solutions)??($default==='unaffected'?self::later($last,$description):null);}
    elseif($start!==''&&$less===''&&$last===''){$range=$start;}
    // "16.1.0 up to *": affected from there on, and no release with a fix. Such a branch is named like any other, it is the one without help.
    elseif($less.$last!==''){$range=self::onwards($start,$less.$last,$a['versions']);$fixed=null;}else{continue;}
    $key="$component\0$range";if(!isset($out[$key])){$out[$key]=['component'=>$component,'vulnerable'=>$range,'fixed'=>$fixed,'path'=>"/containers/cna/affected/$i/versions/$j"];$n++;}
   }
   if($n===0&&$free){$free=array_values(array_filter($free,static fn($v)=>!in_array(mb_strtolower($v),self::NONE,true)));if($free){$out["$component\0-"]=['component'=>$component,'vulnerable'=>null,'fixed'=>implode(', ',array_slice($free,0,8)),'path'=>"/containers/cna/affected/$i/versions"];}}
  }return array_values($out);
 }
 private static function joined(array $lines):array {
  $out=[];foreach($lines as $l){$n=count($out)-1;if(preg_match('~^(.{1,200}): affected ([^;]+)\.$~u',$l,$m)&&!preg_match('~\b(?:before|through)\b~u',$m[2])&&$n>=0&&preg_match('~^'.preg_quote($m[1],'~').': affected (?!.*\b(?:before|through)\b)[^;]+\.$~u',$out[$n])&&mb_strlen($out[$n])+mb_strlen($m[2])<560){$out[$n]=substr($out[$n],0,-1).', '.$m[2].'.';}else{$out[]=$l;}}return $out;
 }
 /** An open range with "unaffected at 2.4.1" inside ends there. */
 private static function closed(array $v):array {
  if(!str_contains((string)($v['lessThan']??'').(string)($v['lessThanOrEqual']??''),'*')){return $v;}$at=array_values(array_filter($v['changes']??[],static fn($c)=>is_array($c)&&($c['status']??'')==='unaffected'&&self::release((string)($c['at']??''))));
  return count($at)===1?['lessThan'=>$at[0]['at']]+array_diff_key($v,['lessThan'=>1,'lessThanOrEqual'=>1]):$v;
 }
 /** How far an open range reaches in words. With higher branches beside it, it ends where its own branch ends: 17.1 has ranges of its own. */
 private static function onwards(string $start,string $end,array $versions):string {
  $branch=preg_match('~^([0-9]+(?:\.[0-9]+)*)\.\*$~D',$end,$m)?$m[1]:'';if($start===''){return $branch===''?'all versions':"all $branch.x versions";}
  if($branch===''&&preg_match('~^[0-9]+(?:\.[0-9]+)+~',$start,$own)){$mine=explode('.',$own[0]);$next=null;
   foreach($versions as $v){if(($v['status']??'')==='affected'&&preg_match('~^[0-9]+(?:\.[0-9]+)+~',(string)($v['version']??''),$m)&&version_compare($m[0],$own[0],'>')){$theirs=explode('.',$m[0]);$same=0;while(isset($mine[$same],$theirs[$same])&&$mine[$same]===$theirs[$same]){++$same;}$next=max($next??0,$same+1);}}
   if($next!==null&&$next<count($mine)){$branch=implode('.',array_slice($mine,0,$next));}}
  return "$start and later".($branch===''?'':" $branch.x releases");
 }
 /** [branch, first release with the fix, index] of the entries "5.10.257 up to 5.10.*: unaffected"; [] when an entry cannot be read. */
 private static function branches(array $versions):array {
  $out=[];foreach($versions as $j=>$v){if(!is_array($v)||($v['status']??'')!=='unaffected'){continue;}$last=(string)($v['lessThanOrEqual']??'');$from=(string)($v['version']??'');if($last===''||$last==='*'){continue;}
   if(!preg_match('~^([0-9]+(?:\.[0-9]+)+)\.\*$~D',$last,$m)||!self::release($from)||!str_starts_with($from,$m[1].'.')){return [];}$out[]=[$m[1],$from,$j];}return $out;
 }
 public static function extract(array $doc,string $cve,array $target):array {
  self::need(($doc['dataType']??'')==='CVE_RECORD'&&($doc['cveMetadata']['cveId']??'')===$cve&&($doc['cveMetadata']['state']??'')==='PUBLISHED'&&is_array($doc['containers']['cna']??null));$c=$doc['containers']['cna'];$p=$c['providerMetadata']??[];
  self::need(is_string($p['orgId']??null)&&$target['vendor']!==null,'SOURCE_ORIGIN_INVALID');$owner=self::owner(strtolower($p['orgId']),$target['vendor']);self::need($owner!==null,'SOURCE_ORIGIN_INVALID');
  $descriptions=self::english($c['descriptions']??[],'/containers/cna/descriptions');self::need((bool)$descriptions);$solutions=self::english($c['solutions']??[],'/containers/cna/solutions');$workarounds=self::english($c['workarounds']??[],'/containers/cna/workarounds');
  $names=[];$subject=[];foreach($c['affected']??[] as $a){$v=self::flat((string)($a['vendor']??''));$n=self::flat((string)($a['product']??''));if($n===''||in_array(mb_strtolower($n),self::NONE,true)){continue;}$names[]=$n;$subject[]=in_array(mb_strtolower($v),self::NONE,true)||str_starts_with(mb_strtolower($n),mb_strtolower($v))?$n:$v.' '.$n;}
  $subject=array_values(array_unique($subject));self::need((bool)$subject);$parts=[];$excluded=[];$cut=static fn(string $why,string $path)=>['locator'=>'CVE:'.$path,'reason'=>$why];
  $parts[]=['text'=>implode(', ',array_slice($subject,0,12)).' '.$cve,'locator'=>'CVE:/containers/cna/affected#subject=/cveMetadata/cveId'];
  $about=[];$actions=[];
  foreach($descriptions as $path=>$value){$clean=self::withoutDebug(self::plain($value));if($clean!==str_replace("\r",'',self::plain($value))){$excluded[]=$cut('DEBUG_OUTPUT',$path);}$text=self::lines($clean);if($text===''||mb_strlen($text)>6000){$excluded[]=$cut('SELECTION_LIMIT',$path);continue;}$parts[]=['text'=>$text,'locator'=>'CVE:'.$path];$about[]='CVE:'.$path;break;}
  self::need((bool)$about);
  foreach($solutions+$workarounds as $path=>$value){$text=implode("\n",array_filter(array_map([self::class,'flat'],explode("\n",self::plain($value))),static fn($l)=>$l!==''));if(mb_strlen($text)<20){continue;}if(mb_strlen($text)>4000||count($actions)>=3){$excluded[]=$cut('SELECTION_LIMIT',$path);continue;}$parts[]=['text'=>$text,'locator'=>'CVE:'.$path];$actions[]='CVE:'.$path;}
  $prose=self::lines(implode("\n\n",array_map([self::class,'plain'],$descriptions)));$same=self::same($prose,$cve);$ranges=self::ranges($c['affected']??[],implode("\n",array_map([self::class,'plain'],$solutions)),$prose,$same['releases']??[]);$rows=[];$lines=[];
  foreach($ranges as $r){if(isset($r['open'])){$lines[]="{$r['component']}: affected; the release with the fix is in a list of the vendor".($r['open']!==''?': '.$r['open']:'').'.';continue;}if($r['vulnerable']===null&&$r['fixed']===null){if(($r['commits']??0)>0){$lines[]="{$r['component']}: fixed in the source code, listed by commit.";}continue;}$line=$r['vulnerable']===null?"{$r['component']} {$r['fixed']}: not affected.":"{$r['component']}: affected {$r['vulnerable']}".($r['fixed']!==null?"; fixed in {$r['fixed']}.":'.');if(mb_strlen($line)>600){continue;}$lines[]=$line;if($r['vulnerable']!==null&&$r['fixed']!==null&&(self::release($r['fixed'])||self::named($r['fixed'])||!preg_match('~[0-9]\.[0-9]~',$r['fixed']))){$rows[]=['component'=>$r['component'],'vulnerable'=>$r['vulnerable'],'fixed'=>$r['fixed'],'line'=>$line,'locator'=>'CVE:'.$r['path']];}}
  // A table is complete or absent. Long lists stay evidence without a table; very long ones are only named in the audit.
  // "affected SAP_BASIS 702", "affected SAP_BASIS 731" ... of one component without a fix are one statement.
  $lines=self::joined($lines);if(count($rows)>self::MAX_ROWS||count($rows)!==count(array_filter($ranges,static fn($r)=>!isset($r['commits'])))){$rows=[];}if($lines&&count($lines)<=self::MAX_LINES){$parts[]=['text'=>implode("\n",$lines),'locator'=>'CVE:/containers/cna/affected#template=cna-affected/1'];}elseif($lines){$excluded[]=$cut('SELECTION_LIMIT','/containers/cna/affected');$rows=[];}
  $cwes=[];foreach($c['problemTypes']??[] as $t){foreach($t['descriptions']??[] as $d){if(preg_match('/^CWE-[1-9][0-9]{0,4}$/D',(string)($d['cweId']??''))){$cwes[$d['cweId']]=true;}}}if($cwes){$parts[]=['text'=>implode("\n",array_keys($cwes)),'locator'=>'CVE:/containers/cna/problemTypes'];}
  $needs=self::conditions($c['metrics']??[]);if($needs!==null){$parts[]=['text'=>$needs[0],'locator'=>'CVE:'.$needs[1].'#template=cna-cvss/1'];}
  $title=self::flat(self::plain($c['title']??''));if($title===''){$title=$subject[0].' '.$cve;}
  return ['text'=>$title."\n".implode("\n",array_column($parts,'text')),'parts'=>$parts,'title'=>mb_substr($title,0,500),
   'extraction'=>['policy'=>self::POLICY,'source'=>'cve-record-cna','container'=>'CVE:/containers/cna','selection_applied'=>true,'covered_cves'=>[$cve],'target_locators'=>array_column($parts,'locator'),'description_locators'=>$about,'action_locators'=>$actions,'names'=>array_values(array_unique(array_slice($names,0,12))),'excluded'=>$excluded,'affected_rows'=>$rows],
   'cna_record'=>['cve'=>$cve,'org_id'=>$owner['org_id'],'short_name'=>mb_substr((string)($p['shortName']??$owner['short_names'][0]),0,80),'date_updated'=>mb_substr((string)($p['dateUpdated']??$doc['cveMetadata']['dateUpdated']??$doc['cveMetadata']['datePublished']??''),0,40)]+($same!==null?['same_vulnerability'=>$same]:[])+(preg_match('~^[0-9]{4}-[0-9]{2}-[0-9]{2}(?=T)~',(string)($doc['cveMetadata']['datePublished']??''),$day)===1?['date_published'=>$day[0]]:[])];
 }
}
