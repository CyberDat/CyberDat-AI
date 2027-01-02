<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/auto-policy.php';
require_once __DIR__.'/identity-runtime.php';require_once __DIR__.'/cna.php';
/** Conservative source-bound compiler. Never calls a model or writes Research. */
final class CDCA_C2_Auto_Plan {
 public static function target(array $e,array $raw):array{return CDCA_C2_Identity_Runtime::target($e,$raw);}
 public static function topic(array $e,array $raw,array $target): array {
  $subject=$target['cve']??('report:'.hash('sha256',$raw['canonical_url']??''));$kind='cve';
  if($target['cve']===null){$text=($raw['original_title']??'').' '.($raw['summary']??'');$p=CDCA_C2_Auto_Policy::data()['blueprint_patterns'];$kind=preg_match('~'.$p['INCIDENT'].'~u',$text)?'incident':(preg_match('~'.$p['CAMPAIGN_OR_MALWARE'].'~u',$text)?'campaign':'research');}
  return ['kind'=>$kind,'primary_cve'=>$target['cve'],'product'=>CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']),'vendor_id'=>mb_strtolower($target['vendor']),'subject_key'=>$subject];
 }

 /** Exact proof; domains identify organizations but cannot prove originality alone. */
 public static function proof(array $source,array $target,?array $groupCves=null,array $records=[]): array {
  $allowed=$groupCves??($target['cve']===null?[]:[$target['cve']]);$entry=null;$proof=null;$verified=false;$role='other_official';$org=null;$report=null;$text='';
  if(($source['source']??'')==='kev'&&($source['active']??null)===true&&($source['kev_confirmed']??null)===true&&count($source['cves']??[])===1&&!array_diff($source['cves'],$allowed)&&is_array($source['cisa_original']??null)){
   $url=parse_url($source['url']??'');$o=$source['cisa_original'];
   if(($url['scheme']??'')==='https'&&in_array($url['host']??'', ['www.cisa.gov','cisa.gov'],true)&&($url['path']??'')==='/known-exploited-vulnerabilities-catalog'&&!empty($o['dateAdded'])&&!empty($o['shortDescription'])){
    $proof='official_kev';$verified=true;$role='cisa_kev';$org='us-cisa';$entry='cisa_kev';$report='kev:'.$source['cves'][0];
   }
  }elseif(($source['source']??'')==='nvd'&&count($source['cves']??[])===1&&!array_diff($source['cves'],$allowed)&&str_starts_with($source['url']??'','https://nvd.nist.gov/vuln/detail/')){
   if(($source['url']??'')==='https://nvd.nist.gov/vuln/detail/'.$source['cves'][0]){$proof='official_registry_projection';$verified=true;$role='nvd';$org='us-nist';$entry='nvd';$report='nvd:'.$source['cves'][0];}
  }elseif(isset($source['cna_record'])){
   $p=$source['vendor_bulletin']??[];$r=$source['cna_record'];$owner=CDCA_C2_CNA::owner($r['org_id'],(string)$target['vendor']);
   $verified=$owner!==null&&in_array($r['cve'],$allowed,true)&&$source['url']===CDCA_C2_CNA::url($r['cve'])&&($p['final_url']??null)===$source['url']&&preg_match('/^[a-f0-9]{64}$/D',$p['response_sha256']??'')===1&&hash_equals($p['text_sha256']??'',hash('sha256',$source['extracted_text']??''))&&($p['detector']['finding_count']??null)===0;
   if($verified){$role='vendor_advisory';$org=$owner['independence_group'];$entry=CDCA_C2_CNA::ENTRY;$proof='fetched_first_party';$report=CDCA_C2_Auto_Policy::reportId($source['extracted_text']);}
  }elseif(isset($source['vendor_bulletin'])||isset($source['story_retrieval'])){
   try{$row=CDCA_C2_Story_HTTP::entry($source['url']);$entry=$row['id'];$org=$row['independence_group'];$role=$row['role'];$p=$source['vendor_bulletin']??$source['story_retrieval'];
    // Only the existing extractor can mint these sealed artifacts. No proof from an arbitrary Research URL.
    $verified=($p['final_url']??null)===$source['url']&&preg_match('/^[a-f0-9]{64}$/D',$p['response_sha256']??'')===1&&hash_equals($p['text_sha256']??'',hash('sha256',$source['extracted_text']??''))&&($p['detector']['finding_count']??null)===0;
    // An entry with a condition is proved by the record of a CVE of this topic, read again here, and by nothing else.
    $fits=isset($row['condition'])?(bool)array_filter($records,static fn($r)=>in_array($r['cve'],$allowed,true)&&CDCA_C2_CNA::permits($row,$source['url'],$r)):($role==='vendor_advisory'?CDCA_C2_Story_HTTP::vendorMatches($row,$target['vendor']):CDCA_C2_Auto_Policy::originalStatement($source['extracted_text']??''));
    if($verified&&$fits){$proof='fetched_first_party';$report=CDCA_C2_Auto_Policy::reportId($source['extracted_text']);}
    else{$verified=false;}
   }catch(Throwable $e){/* A link is not an original-report proof. */}
  }
  $parts=$source['parts']??[];$text=implode("\n",array_column($parts,'text'));if($proof==='official_kev'){$text=implode("\n",$source['cisa_original']);}
  $mentioned=CDCA_C2_Scope::cves($text);$scope=!array_diff($mentioned,$allowed);
  return ['source_id'=>$source['id'],'organization'=>$org,'report_id'=>$report,'proof'=>$proof,'proof_verified'=>(bool)$verified,'role'=>$role,'content_truncated'=>($source['content']['content_truncated']??null),'scope_certain'=>$scope&&($target['cve']===null?($source['cves']??[])===[]:(!empty($source['cves'])&&!array_diff($source['cves'],$allowed))),'derived_from'=>[],'text'=>$text,'registry_entry'=>$entry,'content_sha256'=>$source['content_hash']??null,'url'=>$source['url']??null,'metadata_origin'=>$source['automatic_metadata_origin']??null];
 }
 /** Software versions of a line: dotted numbers, also with a leading v or as a branch ("V1.20", "7.0.x"); never a score, a percentage or a size. */
 public static function versions(string $text):array {
  preg_match_all('~(?:(?<![\w.])|(?<=[ (][A-Z]{2}\.)|(?<=^[A-Z]{2}\.))[vV]?[0-9]+(?:\.[0-9]+)+(?=(?:\.[xX*])+(?![\w.])|(?![\w]|\.[\w*]))~u',$text,$hits,PREG_OFFSET_CAPTURE);$out=[];
  foreach($hits[0] as [$literal,$offset]){$before=substr($text,max(0,$offset-40),min(40,$offset));$after=substr($text,$offset+strlen($literal),12);if(substr_count($literal,'.')===1&&(preg_match('~(?:cvss|score|severity|rating)[^.;,]{0,24}$~i',$before)||preg_match('~^\s*(?:%|percent\b|/\s*10|[KMG]B\b|million\b|billion\b)~i',$after))){continue;}$out[]=[$literal,$offset];}return $out;
 }
 /** One number nobody can type (score or release?) costs its line, never the whole story. */
 private static function resolvable(array $legacy,array $units,array $annotations,CDCA_C2_Facts $facts,array &$omitted):array {
  $fields=[];foreach($legacy['evidence']['sources'] as $i=>$source){$j=0;foreach($legacy['evidence']['fragments'] as $f){if($f['source_id']===$source['id']){$fields['/sources/'.$i.'/fragments/'.($j++).'/text']=$f['text'];}}}
  $hints=[];foreach($annotations as $a){if($a['kind']!=='version'){continue;}try{$hints[CDCA_C2_Facts::canonical('version',mb_substr($fields[$a['pointer']],$a['start'],$a['end']-$a['start']))]=true;}catch(CDCA_C2_Error $e){/* An untypable literal is found by the scan below. */}}
  $hints=array_map(static fn($v)=>CDCA_C2_JSON::object(['id'=>'H','kind'=>'version','canonical'=>(string)$v]),array_keys($hints));$kept=[];
  $reason=static function(string $text)use($facts,$hints):?string {try{$facts->discover($text,$hints);return null;}catch(CDCA_C2_Error $e){return $e->getMessage();}};
  foreach($units as $u){$text=mb_substr($fields[$u['pointer']],$u['start'],$u['end']-$u['start']);if($reason($text)===null){$kept[]=$u;continue;}$start=$u['start'];$run=null;
   foreach(explode("\n",$text) as $line){$end=$start+mb_strlen($line);$why=$line===''?null:$reason($line);if($why!==null){$omitted[]=['source_id'=>$u['source_id'],'pointer'=>$u['pointer'],'start'=>$start,'end'=>$end,'reason'=>$why];if($run!==null){$kept[]=$run;$run=null;}}elseif($run===null){$run=['start'=>$start,'end'=>$end]+$u;}else{$run['end']=$end;}$start=$end+1;}if($run!==null&&$run['end']>$run['start']){$kept[]=$run;}}
  $inside=array_values(array_filter($annotations,static function($a)use($kept,$fields){$hit=false;foreach($kept as $u){if($u['source_id']===$a['source_id']&&$u['pointer']===$a['pointer']&&$u['start']<=$a['start']&&$a['end']<=$u['end']){$hit=true;break;}}if(!$hit){return false;}if($a['kind']!=='version'){return true;}try{CDCA_C2_Facts::canonical('version',mb_substr($fields[$a['pointer']],$a['start'],$a['end']-$a['start']));return true;}catch(CDCA_C2_Error $e){return false;}}));return [$kept,$inside];
 }
 /** An instruction to look at something, not the noun ("an authorization check occurs in middleware") and not a flaw ("fails to verify the signature"). */
 public static function saysHowToCheck(string $text): bool {
  return (bool)preg_match('~(?:(?:^|[.!?:;]\s+|\n\s*)(?:please\s+)?|\b(?:should|must|can|please)\s+(?:also\s+)?|(?<!fails )(?<!failed )(?<!failure )(?<!not )(?<!unable )\bto\s+)(?:check|review|verify|confirm|determine)\b(?!\s+(?:occurs?|fails?|is|was))~iu',$text);
 }
 private const ABOUT='~^(?:summary|overview|description|details?|impact|issue|problem|background|(?:vulnerability|technical|security) (?:details?|description|information|summary|overview|impact)|what (?:happened|is the (?:issue|problem|vulnerability)))\b~iu';
 private const ACTION='~^(?:solutions?|fix(?:es|ed)?|remediations?|resolutions?|workarounds?|mitigations?|patch(?:es)?|recommendations?|recommended (?:actions?|solutions?)|what (?:should|must|can|do) (?:i|you|customers|administrators|users)|how to (?:fix|update|upgrade|resolve)|security updates?)\b~iu';
 /** The heading of a bulletin section: a short first line above more text. */
 private static function heading(string $text):string {$l=explode("\n",$text,2);return isset($l[1])&&mb_strlen($l[0])<=120?trim($l[0]):'';}
 private static function overlap(string $a,string $b):float {$w=static fn($t)=>array_unique(array_map([CDCA_C2_Story::class,'norm'],CDCA_C2_Story::words($t)));$x=$w($a);$y=$w($b);return $x&&$y?count(array_intersect($x,$y))/min(count($x),count($y)):0.0;}
 /**
  * The passages a story is told from, chosen by their place in the source and never by their wording: the description field of
  * the vendor's own CVE record, the description section of its bulletin, the required action of CISA KEV, the solution fields
  * and sections of the vendor. Returns [descriptions, actions, background] as lists of [source, fragment].
  */
 private static function passages(stdClass $s,array $extractions,array $cves):array {
  // The story is written in English and every sentence is checked against its source: a text in another script proves nothing here.
  $latin=static fn(string $t)=>preg_match_all('/\p{Latin}/u',$t)*2>=preg_match_all('/\p{L}/u',$t);
  $record=[];$sections=[];$loose=[];$kev=[];$actions=[];$background=[];$starts=static function(string $locator,array $list):bool {foreach($list as $l){if(str_starts_with($locator,$l)){return true;}}return false;};
  foreach($s->sources as $i=>$src){if($src->content_truncated!==false){continue;}$x=$extractions[$i]??[];
   foreach($src->fragments as $f){if($f->kind==='cve_metadata'||!$latin($f->text)){continue;}$long=mb_strlen($f->text)>=CDCA_C2_Story_Rules::data()['description_min_length'];
    if($src->role==='cisa_kev'){if(str_contains($f->locator,CDCA_C2_Story_Rules::data()['kev_action_locator'])&&!in_array($f->text,array_map(static fn($p)=>$p[1]->text,$kev),true)){$kev[]=[$src,$f];}continue;}
    if($src->role==='nvd'){if($long){$background[]=[$src,$f];}continue;}
    if(!in_array($src->role,CDCA_C2_Story::data('derivation-policy')['mechanism_roles'],true)){continue;}
    if(($x['policy']??'')===CDCA_C2_CNA::POLICY){if($long&&$starts($f->locator,$x['description_locators'])){$record[]=[$src,$f];}elseif($starts($f->locator,$x['action_locators'])){$actions[]=[$src,$f];}continue;}
    $head=self::heading($f->text);if($src->role==='vendor_advisory'&&preg_match(self::ACTION,$head)){if(!preg_match('~\bno (?:known |available )?workarounds?\b~iu',$f->text)){$actions[]=[$src,$f];}continue;}
    if(!$long||str_contains($f->locator,'#subject=')){continue;}if(preg_match(self::ABOUT,$head)||preg_match('~\b(?:how could an attacker|what (?:type of information|kind of security feature|privileges?) (?:could|would))\b~iu',$f->text)){$sections[]=[$src,$f];}elseif(array_filter(CDCA_C2_Story_Rules::sentences($f->text),static fn($t)=>count(CDCA_C2_Story::words($t))>=8)){$loose[]=[$src,$f];}
   }
  }
  usort($loose,static fn($a,$b)=>mb_strlen($b[1]->text)<=>mb_strlen($a[1]->text));$max=max(3,count($cves));$about=array_slice($record,0,$max);
  // Without a description field or section: per CVE the longest passage that names it, else the longest one.
  if(!$about&&!$sections&&$loose){foreach($cves as $cve){foreach($loose as $p){if(in_array($cve,CDCA_C2_Scope::cves($p[1]->text),true)){if(!in_array($p,$sections,true)){$sections[]=$p;}break;}}}$sections=$sections?:[$loose[0]];}
  foreach($sections as $p){if(count($about)>=$max){break;}if(!array_filter($about,static fn($q)=>$q[0]->id!==$p[0]->id&&self::overlap($q[1]->text,$p[1]->text)>=0.6)){$about[]=$p;}}
  return [$about,array_slice(array_merge($kev,$actions),0,6),array_slice($background,0,1)];
 }
 private const WORK_HEAD='~^(?:(?:known |possible |temporary |interim )?(?:workarounds?|mitigations?)(?: and (?:workarounds?|mitigations?))?|if you (?:cannot|can\'t|are unable to) (?:upgrade|update|patch)[^.]*):?$~iu';
 private const FIX_HEAD='~^(?:fix(?:ed)? versions?(?:\(s\))?|fixed (?:releases?|software)|patch(?:es|ed versions?)?|solutions?|resolutions?|remediations?|security updates?)\s*:?$~iu';
 private const AFFECTED_HEAD='~^(?:affected (?:versions?(?:\(s\))?|products?|releases?)|vulnerable (?:versions?|releases?))\s*:?$~iu';
 private const SETUP_HEAD='~^(?:(?:required|vulnerable|affected|exposed) configurations?(?: for exploitation)?|(?:pre-?requisites?|pre-?conditions?|requirements?|conditions?)(?: for (?:exploitation|the attack))?|attack (?:requirements?|conditions?)|exposure(?: criteria)?|determin(?:e|ing) (?:whether|if|the)\b.{0,90}\b(?:vulnerable|enabled|affected|exposed|configuration))\s*:?$~iu';
 private const TRACE_HEAD='~^(?:indicators? of compromise|iocs?|signs? of compromise|(?:compromise |threat )?detection|how to (?:detect|check)\b.{0,60})(?:\s*\([^)]*\))?\s*:?$~iu';
 private const WORK='~\bworkarounds?\b|\b(?:cannot|can\'?t|unable to|not able to|infeasible|impossible|not possible)\b[^.]{0,60}\b(?:upgrad|updat|patch|install)|\b(?:upgrad|updat|patch)\w*[^.]{0,60}\b(?:is infeasible|is not possible|cannot be)|\bare mitigated\b|\bmitigat(?:e|es|ed|ion) (?:this|the|by|can|is)\b|\buntil (?:an?|the|you can) (?:upgrade|update|patch|fix)\b|\bin addition to (?:upgrading|updating|patching)\b|\bto provide temporary\b|\btemporary (?:partial )?protection\b|\bbefore (?:deploying|applying) (?:the|this) (?:shield|workaround|mitigation|hot ?fix)\b~iu';
 private const NO_WORK='~\b(?:no|not any)\s+(?:known\s+|available\s+|complete\s+|other\s+)?(?:workarounds?|mitigations?)\b|\b(?:workarounds?|mitigations?)\b[^.]{0,20}\b(?:not available|none)\b~iu';
 private const SETUP='~\battackers?\b(?:[^.]|\.(?=\w))*\b(?:applications?|servers?|systems?|sites?|devices?|installations?|deployments?|instances?)\b(?:[^.]|\.(?=\w)){0,80}?\bthat (?:allows?|permits?|uses?|enables?|has|have) |\bwhen configured with\b[^.]*\b(?:setting|option|enabled|disabled)\b|\bonly (?:present|exploitable|possible|vulnerable|an issue)\b[^.]{0,20}\b(?:when|if|in|on)\b|\bvulnerab\w*\b[^.]{0,250}\bif (?:the|an?|your) [^.]{0,60} (?:is|are) (?:configured|enabled|deployed|provisioned)\b|\bwhen(?:ever)?\b[^.]{0,200}\b(?:is|are) (?:configured|provisioned|enabled|disabled)\b[^.]{0,160}\b(?:malicious|traffic|can lead|may lead|could lead)\b|\bif the [^.]{3,60} (?:occurs|happens|runs|takes place) in\b|\b(?:when|if) (?:deployed |running |used )?behind an?\b|\bunder (?:the )?default configuration\b[^.]{0,20}\b(?:may|can|could)\b|\b(?:only|if|when|where)\b[^.]{0,200}\b(?:is|are|been|being)\b[^.]{0,40}\b(?:enabled|configured|provisioned|exposed|turned on|activated|installed|reachable|in use)\b[^.]{0,120}\b(?:vulnerab|attack|exploit|requests?|affected|exposed)|\b(?:exposed|affected|vulnerable|exploitable|exploited)\b[^.]{0,80}\b(?:only|if|when|where)\b[^.]{0,160}\b(?:enabled|configured|provisioned|exposed|turned on|activated|in use|running)\b|\b(?:must|has to|have to|needs? to) (?:be|have) [^.]{0,60}\b(?:enabled|configured|exposed)\b[^.]{0,80}\b(?:vulnerab|attack|exploit)|\b(?:successful attack|exploitation|the attack(?:er)?|exploit) (?:requires|needs|depends)\b|\battackers? (?:must|needs? to|has to|have to)\b|\battackers? with (?:possession|knowledge)\b|^(?:if|where|when)\b[^.]{10,200}\battackers?\b[^.]{0,40}\b(?:can|could|may|might)\b|\b(?:anonymous access|default configuration)\b[^.]{0,60}\b(?:enabled|vulnerab|affected|will work)~iu';
 private const EXTRA='~\b(?:restart|reboot|rotate|revoke|reset|re-?image|rebuild|reinstall|invalidate|terminate all|change (?:all )?(?:the )?(?:passwords?|credentials?|keys?)|run update\.php|must run to|recommended actions|will now fail|migrate|discontinue|renew|restor\w*|hardening (?:measures?|releases?)|incident[- ]response|service[- ]impacting|apply all|securing|follow the instructions)\b|\bbe (?:urgently )?changed\b~iu';
 private const TRACE='~\bindicators? of compromise\b|\bsigns? of (?:compromise|exploitation)\b|\binvestigate\b[^.]{0,80}\b(?:unexpected|suspicious|unusual|activity|logs?)\b|\bmay warrant review\b~iu';
 private const ASIDE='~\bconsiders any workarounds\b|\bvulnerability policy\b|\b(?:for|find) (?:more|additional|further) (?:information|details|guidance)\b|\bfor information (?:about|on)\b|\bsection of this\b|\bsee the\b|\bplease see\b|\blicens(?:e|ing)\b|\bfield notice\b|\bterms of\b|\bservice contract|\bregression test|\bunit tests?\b|\bcommit [0-9a-f]{6}|\b(?:the|this|a) commit\b|\bevaluate the operational\b|\bshould be aware\b|\bcustomer action\b|\brequires customer action\b|\bknown to be affected\b|\bconfirmed that this vulnerability does not affect\b|\bdoes not affect the following\b|\bbelow workaround\b|\bworkarounds?(?: listed| described)? below\b|\bfollowing workarounds?\b|\bconsult the\b|\bfor instructions\b|\b(?:left|right) column\b|\bas indicated in this section\b|\bpriority ratings?\b|\bapplicability (?:to|and)\b|\bduring standard operations\b|^the following example\b|\bhas the same format\b|\b(?:left|right) column\b|\bresponse team \(PSIRT\) validates\b|\bcontains instructions for obtaining\b~iu';
 private const REST='~^(?:additional (?:documentation|information)|acknowledg\w+|notes?|references?|response matrix|known attack vectors|change log|impact|credits?|timeline|version(?: affected)?(?: solution)?)\b[^.]{0,40}$~iu';
 private const LOOK='~\b(?:logs?|accounts?|commands?|cli|files?|run|sites?|unexpected|unauthori[sz]ed|suspicious|whether|if (?:your|you|the)|which|version|settings?|configured)\b~iu';
 private const SUSPECT='~\b(?:exploitation|compromise) is suspected\b|\bif (?:you|your [\w ]{1,40}|the [\w ]{1,40}) (?:suspects?|(?:is|are|was|were|has been|have been) (?:already )?compromised)\b|\bmay (?:still |already )?have been compromised\b|\bif it appears\b|\bif (?:the following )?indicators?\b[^.]*\b(?:located|found)\b~iu';
 private const AFFECTED='~^(?:this|the|these) (?:vulnerabilit(?:y|ies)|issues?|flaws?) (?:only )?affects?\b|^only [^.]{3,120}\b(?:are|is) affected\b~iu';
 private const GOES_ON='~^(?:disabling|alternatively|this (?:workaround|mitigation|will|setting)|then\b|finally\b|or\b|also\b|after (?:that|this)|if (?:the|this|you)|note that|important:|however,?|therefore\b|this may include\b)~iu';
 /** An instruction with its steps: "To upgrade a device by using the CLI, do the following:". */
 private const HOWTO='~^to (?:manually |automatically )?(?:upgrade|update|enable|disable|install|apply|fix|restrict|block|turn (?:on|off)|remove|patch|migrate)\b[^.]*(?::$|\buse the\b[^.]*\bcommand\b)~iu';
 /** Who has nothing to do, and which releases get no fix any more. */
 private const UNAFFECTED='~\b(?:is|are) not (?:affected|vulnerable|impacted)\b|\bdoes not (?:impact|affect) \S+ version\b|\bno (?:user |customer |further )?action is (?:required|needed)\b|\bnot required to take any action\b|\bneed not (?:perform|take) any action\b|\bdo(?:es)? not need to be\b|\bautomatically protected\b|\b(?:already|have) (?:been )?(?:patched|upgraded all|updated all)\b|\bhas already upgraded\b|\byou are not vulnerable\b|\balready deployed as part of\b|\balready protected\b|\bis patched by \p{Lu}~iu';
 /** What the vendor did itself: a cloud service, hosted customers. */
 private const DONE='~^(?:\S+ ){1,4}(?:has |have )?(?:already )?(?:remediated|deployed|patched|updated|fixed|mitigated)\b[^.]*\b(?:platform|service|hosted|cloud)\b~iu';
 private const LESS='~\b(?:attack surface|risk)\b[^.]*\breduced\b~iu';
 private const OLD='~(?i:\bend[- ]of[- ](?:life|support|technical support|software maintenance|service)\b|\bno longer (?:supported|maintained)\b|\bdo(?:es)? not receive security\b|\bunsupported versions?\b|\bconsult the below workaround\b)|\bEo(?:TS|L|S)\b~u';
 private const REBUILD='~^(?:recovery|recovering|how to recover|incident response|remediating a compromised)\b[^.]{0,60}$~iu';
 private const ORDER='~^(?:prevent|restrict|disable|protect|use|change|monitor|regularly|implement|upgrade|limit|block|enable|ensure|rotate|review|isolate)\b~iu';
 private const LOOKS='~\b(?:review|check|audit|investigat\w*|look|monitor|compare|search|verify|determine|contact|preserve|examine)\b~iu';
 private const DETAIL='~[0-9]|\bmanually\b|\bwho (?:have|cannot|use)\b|\bif\b|\bhowever\b~iu';
 private const FIXED='~\b(?:fix(?:es|ed)?|patch(?:es|ed)?|updates?|hotfix(?:es)?|releases?|versions?)\b~iu';
 /** How many units of a kind are told. What is over the limit of "advice" and "check" is named in the story (kind "more"); any other step that cannot be carried over stops the import. */
 private const TOLD=['done'=>3,'recovery_step'=>3,'affected'=>1,'condition'=>3,'settings'=>2,'version'=>2,'record'=>4,'unaffected'=>3,'fix'=>3,'builds'=>1,'pending'=>2,'withdrawn'=>1,'unfixed'=>1,'eol'=>2,'note'=>2,'howto'=>3,'workaround'=>8,'mitigation'=>5,'no_workaround'=>1,'advice'=>5,'recovery'=>1,'check'=>4,'ioc'=>1];
 /** Words of all steps together a story has room for. Instructions, advice and checks that do not fit are named by "more"; at least ROOM_LEAST words of them stay. */
 private const ROOM=540;private const ROOM_LEAST=110;
 private const MUST=['condition','settings','pending','note','workaround','mitigation'];
 /** Neighbouring lines of one passage as one unit, at most eight. */
 private static function lines(array $units):array {$out=[];foreach($units as $u){$n=count($out)-1;if($n>=0&&$out[$n]['fragment_ids']===$u['fragment_ids']&&substr_count($out[$n]['text'],"\n")<7){$out[$n]['parts'][]=$u['text'];$out[$n]['text'].="\n".$u['text'];}else{$out[]=$u;}}return $out;}
 /** Lines a page or a CSAF note breaks in the middle of a sentence are put together again; the line breaks stay inside, so every offset holds. */
 private static function unwrap(array $lines):array {
  $out=[];foreach($lines as $l){$n=count($out)-1;$prev=$n>=0?$out[$n]:'';$tail=strrchr("\n".$prev,"\n");if($n>=0&&mb_strlen(trim($tail))>=55&&preg_match('~[^.!?:;)\]"”]$~u',$prev)===1&&preg_match('~^[\p{Ll}(]~u',$l)===1){$out[$n].="\n".$l;}else{$out[]=$l;}}return $out;
 }
 /** A line that opens a new part of the text: short, no sentence, no version, and not an item of a list of fixed products. */
 private static function opensPart(string $bare,?string $section,bool $last):bool {return !$last&&mb_strlen($bare)<=80&&!preg_match('~[.!?:;,)]$|[0-9]~u',$bare)&&count(CDCA_C2_Story::words($bare))<=8&&!($section==='fix'&&preg_match('~\b(?:fixed|patched)\b~iu',$bare));}
 /**
  * What the vendor tells the reader to do and what has to be set up for the attack, in the vendor's own words and never
  * shortened: the fix (when no version table says it), every workaround, further steps after the update, and how to look
  * for the attack. Settings and commands stay exact. Returns the units and an account of the lines left out.
  */
 private static function steps(stdClass $s,array $extractions,bool $table,bool $torn,bool $mixed=false,string $branches=''):array {
  $found=[];$left=[];$withdrawn=CDCA_C2_Story_Rules::fixWithdrawn(CDCA_C2_Story_Rules::vendorTexts($s));$rules=CDCA_C2_Story_Rules::data();
  foreach($s->sources as $i=>$src){if($src->role!=='vendor_advisory'||$src->content_truncated!==false){continue;}
   foreach($src->fragments as $f){if($f->kind==='cve_metadata'||str_contains($f->locator,'#subject=')||str_contains($f->locator,'#template=')||preg_match('~'.$rules['steps']['change_log'].'~iu',$f->text)===1/* written for programmers: its orders are for the next author of the code */||preg_match_all('/\p{Latin}/u',$f->text)*2<preg_match_all('/\p{L}/u',$f->text)){continue;}
    $section=str_contains($f->locator,'/workarounds/')?'workaround':(str_contains($f->locator,'/solutions/')?'fix':null);$run=null;$open=false;$sample=false;$offset=0;$lines=explode("\n",$f->text);$items=0;$star=preg_match('~[0-9][*†‡](?:\s|$)~u',$f->text)===1;$mechanism=str_contains($f->locator,'/descriptions/');
    $unit=static function(string $kind,string $text)use(&$found,$src,$f){$found[]=['kind'=>$kind,'text'=>$text,'source_id'=>$src->id,'fragment_ids'=>[$f->id]];};
    $close=static function()use(&$run,$unit,$f){if($run!==null){$unit($run['kind'],trim(substr($f->text,$run['from'],$run['to']-$run['from'])));$run=null;}};
    $lines=self::unwrap($lines);
    foreach($lines as $n=>$line){$at=$offset;$offset+=strlen($line)+1;$bare=trim(str_replace("\n",' ',$line));if($bare===''){continue;}$last=!isset($lines[$n+1]);
     if($star&&preg_match('~^[*†‡]\s?\p{L}~u',$bare)&&mb_strlen($bare)>20){$close();$unit('note',$bare);$open=false;continue;}
     // The list of an instruction ends where a new part opens: its items are sentences, the title of a part is not.
     if($open&&$items>0&&self::opensPart($bare,null,false)&&preg_match('~^\p{Lu}~u',$bare)){$close();$open=false;$section=null;continue;}$items=$open&&preg_match('~[.!]$~u',$bare)?$items+1:0;
     // "Software Feature Possible Vulnerable Configuration SSL VPN": the first line of a table of vulnerable settings.
     if($section==='setup'&&preg_match('~^.{0,40}\bFeatures?\b.{0,40}?\bConfigurations? (?=\p{Lu})~u',$bare,$k)){$from=$at+strpos($line,$bare)+strlen($k[0]);$run=['kind'=>'settings','from'=>$from,'to'=>$at+strlen($line)];$section='settings';continue;}
     if($section==='settings'){if(!preg_match('~[.!?:]$~u',$bare)&&!preg_match('~^note\b~iu',$bare)){$run['to']=$at+strlen($line);continue;}$close();$section=null;if(preg_match('~^Note:\s+(?=.*\bfeatures? (?:is|are) enabled from\b)~u',$bare,$k)){$unit('check',trim(substr($line,strpos($line,$bare)+strlen($k[0]))));continue;}}
     if(preg_match(self::WORK_HEAD,$bare)){$close();$section='workaround';$open=false;if(preg_match('~^if ~iu',$bare)){$run=['kind'=>'workaround','from'=>$at,'to'=>$at+strlen($line)];$open=true;}continue;}
     if($section==='workaround'&&preg_match('~^none\.?$~iu',$bare)){$close();$unit('no_workaround',$bare);$section=null;continue;}
     if(preg_match(self::REBUILD,$bare)&&!$last){$close();$unit('recovery',$bare);$section='recovery';$open=false;continue;}
     if(preg_match(self::TRACE_HEAD,$bare)){$close();$section='trace';$open=false;continue;}
     if($section!=='trace'||!preg_match('~^[^.!?]{0,60}$~u',$bare)){if(preg_match(self::SETUP_HEAD,$bare)&&!$last){$close();$section='setup';$open=false;continue;}}
     if(preg_match(self::REST,$bare)&&($section==='workaround'||$open)){$close();$section=null;$open=false;continue;}
     // A listing of a console session is an example, and the page may have lost its placeholders: the sentences around it say what to do.
     if($section==='workaround'&&preg_match('~^(?:for )?examples?:?$~iu',$bare)){$close();$sample=true;continue;}if($sample){if(!preg_match('~[.!?]$~u',$bare)&&!(preg_match('~^\p{Lu}~u',$bare)&&count(CDCA_C2_Story::words($bare))>=8)){$left[]=['EXAMPLE',$bare];continue;}$sample=false;}
     if(preg_match(self::AFFECTED_HEAD,$bare)){$close();$section='affected';$open=false;continue;}
     if(preg_match(self::FIX_HEAD,$bare)){$close();$section='fix';$open=false;continue;}
     if(self::opensPart($bare,$section,$last)&&!$open&&!(in_array($section,['affected','fix'],true)&&$run!==null)){$close();if(preg_match('~^\p{Lu}~u',$bare)){$section=null;}continue;}
     if(preg_match('~'.$rules['steps']['build'].'~u',$bare)){if($run!==null&&$run['kind']==='builds'){$run['to']=$at+strlen($line);}else{$close();$run=['kind'=>'builds','from'=>$at,'to'=>$at+strlen($line)];}continue;}
     // "Note: Cisco SCC Firewall Management is upgraded by Cisco. ... No user action is required.": said together or not at all.
     if(preg_match('~^Note:\s+~u',$bare,$k)&&mb_strlen($bare)<=700&&preg_match(self::UNAFFECTED,$bare)){$close();$open=false;$unit('unaffected',trim(substr($line,strlen($k[0]))));continue;}
     if(preg_match('~^Note:\s+~u',$bare,$k)&&mb_strlen($bare)<=500&&preg_match(self::LESS,$bare)){$close();$open=false;$unit('mitigation',trim(substr($line,strlen($k[0]))));continue;}
     // "FortiManager 7.4 Not affected": rows of a table that need no action.
     if(preg_match('~^\S.{2,60}[0-9]\S* Not affected(?: Not Applicable)?$~iu',$bare)){if($run!==null&&$run['kind']==='unaffected'){$run['to']=$at+strlen($line);}else{$close();$run=['kind'=>'unaffected','from'=>$at,'to'=>$at+strlen($line)];}continue;}
     if(preg_match('~^Note:\s+~u',$bare,$k)&&mb_strlen($bare)<=900&&preg_match('~\brecommends?\b[^.]*\b(?:upgrad|updat|migrat|restor|install)\w*~iu',$bare)&&!preg_match('~\bfor instructions\b~iu',$bare)){$close();$open=false;$unit('advice',trim(substr($line,strlen($k[0]))));continue;}
     preg_match_all('~\S.*?(?:[.!?](?=\s|$)(?!\s+\p{Ll})|$)~us',$line,$m,PREG_OFFSET_CAPTURE);
     // An answer without its question is no statement: "No, if you install CU1, you must then install ...".
     $asked=$n>0&&str_ends_with(trim($lines[$n-1]),'?')?$at-strlen($lines[$n-1])-1:null;
     foreach($m[0] as [$x,$p]){if($x===''){continue;}$from=$at+$p;$to=$from+strlen($x);$answer=preg_match('~^(?:Yes|No)\b~u',$x)===1?($p>0&&preg_match('~\?\s*$~u',substr($line,0,$p))===1?$at+strlen($line)-strlen(ltrim($line)):$asked):null;// A table row read as one line: "MiCollab 10.3 (10.3.0.18) and earlier" | "Mitel provided a patch ..." are two statements.
      if(preg_match('~^(.{3,90}?[0-9)]\s+(?:and|or) (?:earlier|prior|below|older|lower))\s+(?=\p{Lu}\p{L}+ (?:has |have )?(?:provided|provides|released|recommends|issued|published|fixed)\b)~u',$x,$row)){$unit('affected',$row[1]);$from+=strlen($row[0]);$x=substr($x,strlen($row[0]));}
      $plain=str_replace("\n",' ',CDCA_C2_Story_Rules::stepText($x));$words=count(CDCA_C2_Story::words($plain));if($answer!==null){$plain=preg_replace('~^(?:Yes|No),?\s+~u','',$plain);$plain=mb_strtoupper(mb_substr($plain,0,1)).mb_substr($plain,1);}$table_line=preg_match('~[.!?:]$~u',$plain)!==1;$upgrade=preg_match('~\b(?:upgrade|update|migrate) (?:\w+ ){0,3}to\b|\brecommended resolution\b~iu',$plain)===1;
      if($open&&preg_match('~^note:~iu',$plain)){$close();$open=false;}
      // Where the instructions stand belongs to the instruction before it ("See the ... article KB000129195 for instructions").
      if($run!==null&&preg_match('~\bKB[0-9]{5,}\b|\bknowledge base article\b~iu',$plain)&&in_array($run['kind'],['fix','workaround','advice','mitigation'],true)){$kind=$run['kind'];}
      elseif(preg_match(self::NO_WORK,$plain)){$kind='no_workaround';}
      elseif(preg_match('~\balready protected\b[^.]*\bshould (?:still )?(?:upgrade|update)\b|\bnot require (?:downloading|installing)\b~iu',$plain)){$kind='advice';}
      elseif($words>=4&&!$mechanism&&preg_match(self::UNAFFECTED,$plain)&&!preg_match('~\bknown to be affected\b|\bnot affected (?:by|products)\b|:$~iu',$plain)&&!($section==='affected'&&$run!==null)){$kind='unaffected';/* "No user action is required." alone does not say for whom */if($words<8&&$p>0&&($run===null||$run['kind']!=='unaffected')&&preg_match('~(?:^|[.!?]\s+)([^.!?]+(?:[.][0-9][^.!?]*)*[.!?])\s*$~us',substr($line,0,$p),$k)===1&&preg_match('~^\W*(?:Yes|No)[.]\s*$~u',$k[1])!==1){$from=$at+strlen(substr($line,0,$p))-strlen(ltrim($k[0],".!? \n"));}}
      elseif($mechanism&&preg_match('~^this does not (?:impact|affect)\b|^(?:deployments?|installations?|systems?|configurations?|instances?|customers?|users?)\b[^.]{0,200}\b(?:is|are) not (?:affected|vulnerable|impacted)\b~iu',$plain)){$kind='unaffected';}
      elseif($withdrawn&&CDCA_C2_Story_Rules::fixWithdrawn([$plain])&&!str_contains($plain,'**')){$kind='withdrawn';}
      elseif($words>=6&&(!$mechanism||str_contains($plain,'not evaluated')||preg_match('~\bmay also be affected\b~iu',$plain))&&preg_match(self::OLD,$plain)&&preg_match('~[.]$~u',$plain)&&!preg_match('~\bimpacted product~iu',$plain)){$kind='eol';}
      elseif($words>=6&&$section!=='workaround'&&preg_match(self::DONE,$plain)&&!preg_match(self::NO_WORK,$plain)){$kind='done';}
      elseif(!$table&&preg_match('~\brecommends? (?:that )?(?:users|customers)\b[^.:]*\bupdate\b[^.:]*\b(?:newest|latest) (?:version|release)s?:?$~iu',$plain)===1){$close();$unit('fix',rtrim(rtrim($x),':'));$open=false;continue;}
      elseif(preg_match('~\bprovides the \S+ Software Checker\b|\bfeatures? (?:is|are) enabled from\b~u',$plain)){$kind='check';}
      elseif($words>=8&&preg_match('~\bdoes not require (?:a |an |any )?(?:software upgrade|(?:product |system )?(?:restart|reboot)|downtime)\b~iu',$plain)&&preg_match('~[.]$~u',$plain)){$kind='note';}
      elseif($words>=6&&preg_match('~\bwill now fail\b|\bmay stop working\b~iu',$plain)&&preg_match('~[.]$~u',$plain)){$kind='note';}
      elseif(preg_match(self::ASIDE,$plain)||str_ends_with($plain,'?')){$kind=null;if($section==='workaround'){$left[]=['ASIDE',$x];}}
      elseif($section==='setup'&&preg_match('~\bfollowing table\b~iu',$plain)){$kind=null;}
      elseif($run!==null&&$run['kind']==='eol'&&$from>$at&&$run['to']>$at){$kind='eol';}
      elseif($run!==null&&$from>$at&&$run['to']>$at&&str_ends_with($plain,':')&&in_array($run['kind'],['check','howto','advice','workaround'],true)){$kind=$run['kind'];}
      elseif($section!=='workaround'&&preg_match(self::HOWTO,$plain)){$kind='howto';}
      elseif(!$mechanism&&CDCA_C2_Story_Rules::upcoming($plain)&&preg_match(self::FIXED,$plain)&&preg_match('~[.!]$~u',$plain)&&!preg_match('~\b(?:third-party|cve)\b~iu',$plain)){$kind=$table||$section==='workaround'?null:'pending';}
      elseif($section==='setup'){$kind=($run!==null&&$run['kind']==='check'&&$open)||preg_match('~^to (?:determine|check|see|verify|find out)\b~iu',$plain)===1?'check':'condition';/* how to look is no condition */}
      elseif($section==='workaround'&&$upgrade&&!preg_match(self::WORK,$plain)){$kind='fix';}
      elseif($section==='workaround'||(preg_match(self::WORK,$plain)&&preg_match('~[.!:]$~u',$plain))){$kind='workaround';}
      elseif($section==='affected'){$kind='affected';}
      elseif(preg_match(self::SUSPECT,$plain)){$kind='advice';}
      elseif(preg_match(self::AFFECTED,$plain)&&!preg_match('~\bfollowing (?:table|list)\b|\bknown to be affected\b~iu',$plain)){$kind='affected';}
      elseif($words>=6&&(!$table_line||$mechanism)&&preg_match(self::SETUP,$plain)&&(preg_match('~[.!]$~u',$plain)||$mechanism)&&!preg_match('~\brecommends?\b|\bto (?:see|check|verify|determine)\b|\buser interaction\b~iu',$plain)){$kind='condition';}
      elseif(preg_match(self::TRACE,$plain)&&$words>=5&&!preg_match('~^[-•*]|[=<>]|::~u',$plain)){$kind='check';}
      elseif($run!==null&&($open||(in_array($run['kind'],['workaround','advice','check','howto','fix','unaffected','done'],true)&&preg_match(self::GOES_ON,$plain)))){$kind=$run['kind'];}
      elseif(($words>=6||preg_match('~\w\.[a-z]{2,4}\b~u',$plain))&&preg_match(self::EXTRA,$plain)&&preg_match('~\b(?:must|should|need to|have to|recommend\w*|required|will now|service[- ]impacting)\b|^(?:for [^,]+, )?(?:please )?(?:restart|reboot|rotate|revoke|reset|run|rebuild|reinstall|change|upgrade|update|migrate|renew|discontinue)\b~iu',$plain)){$kind=$section==='fix'&&!$table&&CDCA_C2_Story_Rules::fixStatement($plain)!==null?'fix':'advice';}
      elseif((CDCA_C2_Story_Rules::fixStatement($plain)!==null&&!str_ends_with($plain,':')&&!preg_match('~^(?:enter|choose|click|select) |\bnotification:|\b(?:allows?|could|may)\b[^.]*\b(?:attackers?|users?)\b~iu',$plain))||($section==='fix'&&!str_ends_with($plain,':')&&!preg_match('~^(?:enter|choose|click|select) ~iu',$plain)&&(preg_match('~[0-9]~',$plain)||preg_match('~\bfixed (?:in|on)\b~iu',$plain)))){$kind=preg_match('~[.!]$~u',$plain)||($section==='fix'&&mb_strlen($plain)<=200&&preg_match('~[0-9]\.[0-9]|\bQ[1-4]\b|\b(?:update|patch|fix pack|build|SP|HF|CU) ?[0-9]|\bfixed\b~iu',$plain))?'fix':null;}
      elseif(self::saysHowToCheck($plain)&&preg_match(self::LOOK,$plain)){$kind='check';}
      elseif($section==='trace'&&$words>=6&&preg_match('~^\p{Lu}.*[.:]$~u',$plain)&&preg_match(self::LOOKS,$plain)&&!preg_match('~[=<>]|::~u',$plain)){$kind='check';}
      else{$kind=null;if($section==='trace'){$unit('ioc',$bare);}elseif($words>=5&&preg_match(self::ORDER,$plain)&&preg_match('~[.]$~u',$plain)){$kind='order';}}
      // A line that starts in the middle of a sentence belongs to something the page or the scope filter cut off.
      if($kind!==null&&$run===null&&!preg_match('~^["“(>=.]*(?:[-–•*]\s+)?[\p{Lu}0-9]~u',$x)&&$answer===null){$left[]=['TORN',$x];$kind=null;}
      if($section==='recovery'&&in_array($kind,['advice','check'],true)){$kind='recovery_step';}
      $open=in_array($kind,['affected','check','workaround','advice','howto'],true)&&(str_ends_with($plain,':')||($open&&mb_strlen($bare)<=400));
      if($kind===null){$close();continue;}if($run!==null&&$run['kind']===$kind&&$kind!=='no_workaround'){$run['to']=$to;}else{$close();$run=['kind'=>$kind,'from'=>$answer??$from,'to'=>$to];}
     }}$close();}}
  // "There are no workarounds. However, there is a mitigation.": what follows is a protection, and the vendor says so.
  if(array_filter($found,static fn($u)=>$u['kind']==='no_workaround')){foreach($found as &$u){if($u['kind']==='workaround'){$u['kind']='mitigation';if(preg_match('~^However,?\s+~u',$u['text'],$k)){$u['text']=substr($u['text'],strlen($k[0]));}}}unset($u);}
  $rowsOnly=[];$rest0=[];foreach($found as $u){if($u['kind']==='unaffected'&&preg_match('~Not affected(?: Not Applicable)?$~iu',$u['text'])===1){$rowsOnly[]=$u;}else{$rest0[]=$u;}}if(count($rowsOnly)>1){$found=array_merge($rest0,self::lines($rowsOnly));}
  // How to see which version runs comes before the update, not after everything else.
  foreach($found as &$u){if($u['kind']==='check'&&preg_match('~\b(?:which|what) version\b|\bversions? of [^.]{3,60} (?:is|are) running\b|\bdetermine their exposure\b|\bsoftware version\b~iu',$u['text'])===1&&!preg_match('~\b(?:compromis|indicator|unauthori[sz]ed|suspicious)~iu',$u['text'])){$u['kind']='version';}}unset($u);
  // "X has remediated an issue" says less than who has the update already.
  if(count(array_filter($found,static fn($u)=>$u['kind']==='done'&&preg_match('~\b(?:hosted|customers|instances)\b~iu',$u['text'])===1))>0){$found=array_values(array_filter($found,static fn($u)=>$u['kind']!=='done'||preg_match('~\b(?:hosted|customers|instances)\b~iu',$u['text'])===1));}
  $kinds=static fn(string $k)=>array_values(array_filter($found,static fn($u)=>$u['kind']===$k));$limit=$rules['steps']['max_length'];$out=[];
  // Next to a version table only a sentence that says what the update changes is worth telling ("which disables ... and rejects ...").
  $fixes=$withdrawn?[]:($table?array_filter($kinds('fix'),static fn($u)=>preg_match('~\bwhich (?!fix|resolv|address|is|are|was|were|has|have|this|includ|contain)\w+s\b|\b(?:librar(?:y|ies)|binar(?:y|ies)|dependenc(?:y|ies))\b~iu',$u['text'])===1):$kinds('fix'));usort($fixes,static fn($a,$b)=>self::fixRank($b['text'])<=>self::fixRank($a['text']));$work=array_merge($kinds('workaround'),$kinds('mitigation'));
  $affected=array_filter($kinds('affected'),static fn($u)=>mb_strlen($u['text'])<=900&&!str_ends_with($u['text'],':')&&(!$table||preg_match('~\b(?:if|when|regardless|only|configur\w+|enabled)\b~iu',$u['text'])));
  // No table and no sentence about who is affected: the short version lines of the vendor's record, unless they contradict the vendor's own text.
  $record=[];$whole=true;if(!$table&&!$torn&&(!$affected||$mixed)){foreach($s->sources as $i=>$src){if(($extractions[$i]['policy']??'')!==CDCA_C2_CNA::POLICY||$src->content_truncated!==false){continue;}
   foreach($src->fragments as $f){if(!str_contains($f->locator,'#template=cna-affected/1')){continue;}$text=implode("\n",array_filter(explode("\n",$f->text),static fn($l)=>!str_contains($l,$rules['source_fix']['line'])));if($text!==''&&mb_strlen($text)<=900&&substr_count($text,"\n")<10&&str_contains($f->text,$text)){$record[]=['kind'=>'record','text'=>$text,'source_id'=>$src->id,'fragment_ids'=>[$f->id]];}elseif($text!==''){$whole=false;}}}}
  // Only the releases that are not affected are listed: the sentence of the description with the limit says who is.
  if(!$table&&!$affected&&$record&&!array_filter($record,static fn($u)=>preg_match('~: affected\b~u',$u['text'])===1)){foreach($s->sources as $src){if($affected||$src->role!=='vendor_advisory'||$src->content_truncated!==false){continue;}foreach($src->fragments as $f){if($affected||!str_contains($f->locator,'/descriptions/')){continue;}foreach(preg_split('~\n|(?<=[.!?])\s+(?=\p{Lu})~u',$f->text) as $x){if(!$affected&&preg_match('~\b(?:before|prior to|through|earlier than|up to)\b[^.]{0,20}?[0-9]+\.[0-9]|[0-9]\S* and (?:earlier|below|prior|older)\b~iu',$x)===1&&!preg_match('~\bnot (?:impact|affect)~iu',$x)&&CDCA_C2_Story_Rules::stepAllowed($x)){$affected=[['kind'=>'affected','text'=>trim($x),'source_id'=>$src->id,'fragment_ids'=>[$f->id]]];}}}}}
  // The list of a record is told whole or not at all.
  if(!$whole||count($record)>self::TOLD['record']||mb_strlen(implode('',array_column($record,'text')))>900){$record=[];}
  // "apply the patches listed in the 'Response Matrix' found below": nothing is below on our page; the record names the releases itself.
  if(array_filter($record,static fn($u)=>str_contains($u['text'],'; fixed in '))){$fixes=array_values(array_filter($fixes,static fn($u)=>preg_match('~\b(?:column|matrix|table|list)\b[^.]*\bbelow\b|\bfound below\b~iu',$u['text'])!==1));}
  // "Affected through 9.0.81" beside "upgrade to 9.0.81 onwards": one of the two is wrong, and the reader is told only what to install.
  if($fixes&&$record&&preg_match('~ through [0-9]+(?:\.[0-9]+)+\.(?:\n|$)~u',implode("\n",array_column($record,'text')))!==1&&CDCA_C2_Story_Rules::rowsContradict(array_map(static fn($l)=>['component'=>'','vulnerable'=>explode('; ',$l)[0],'fixed'=>''],explode("\n",implode("\n",array_column($record,'text')))),['fixed in '.implode(', ',CDCA_C2_CNA::numbers($fixes[0]['text']))])){$good=[];foreach($record as $u){$part=[];foreach(array_merge(explode("\n",$u['text']),[null]) as $l){if($l!==null&&(preg_match('~ through \S+-(?:M|RC|beta|alpha)[0-9.]*\.$~iu',$l)===1||!CDCA_C2_Story_Rules::rowsContradict([['component'=>'','vulnerable'=>explode('; ',$l)[0],'fixed'=>'']],['fixed in '.implode(', ',CDCA_C2_CNA::numbers($fixes[0]['text']))]))){$part[]=$l;}elseif($part){$good[]=['text'=>implode("\n",$part)]+$u;$part=[];}}}$record=$good;}
  // The first sentence about the fix, and what else the vendor says about it for some of the readers.
  $fixes=array_merge(array_slice($fixes,0,1),array_filter(array_slice($fixes,1),static fn($u)=>preg_match(self::DETAIL,$u['text'])===1&&preg_match('~'.$rules['steps']['boilerplate'].'|\bno (?:user )?action is required\b|\balready\b|\bstrongly recommends that customers upgrade to\b~iu',$u['text'])!==1&&mb_strlen($u['text'])<=1300));
  // Versions the record lists as affected without any release that has the fix, when the rest of the article names such releases.
  $unfixed=[];$known=$table?'':implode("\n",array_column($fixes,'text'));$near=static function(string $part)use($known):string {$own=array_filter(explode("\n",$known),static fn($x)=>preg_match('~\b'.preg_quote($part,'~').'\b~iu',$x)===1);return $own?implode("\n",$own):$known;};if(($table||$fixes)&&!$record){foreach($s->sources as $i=>$src){if(($extractions[$i]['policy']??'')!==CDCA_C2_CNA::POLICY||$src->content_truncated!==false){continue;}
   foreach($src->fragments as $f){if(!str_contains($f->locator,'#template=cna-affected/1')){continue;}foreach(explode("\n",$f->text) as $l){if(!preg_match('~: affected (?:.*?\s)?([0-9]+\.Q?[0-9]+)\S* through ([0-9]+\.Q?[0-9]+)\S*\.$~u',$l,$k)||$k[1]!==$k[2]||str_contains($l,'; fixed in')||preg_match('~(?<![\w.])'.preg_quote($k[2],'~').'[. -]~',$near(explode(':',$l)[0]).$branches.' ')===1||preg_match('~\b'.preg_quote(explode(':',$l)[0],'~').' fixed (?:in|on)\b~u',$known)===1){continue;}$unfixed[]=['kind'=>'unfixed','text'=>$l,'source_id'=>$src->id,'fragment_ids'=>[$f->id]];}}}}
  $rest=[];foreach($table?$kinds('builds'):[] as $u){if(preg_match('~help/[0-9]{6,8}~',$u['text'])===1&&CDCA_C2_Story_Rules::fixedBuilds($u['text'])!==''){$rest[]=$u;continue;}foreach(explode("\n",$u['text']) as $l){if(preg_match('~^([0-9.]+):~',trim($l),$k)===1&&!str_contains($branches.' ',' '.$k[1].' ')&&CDCA_C2_Story_Rules::fixedBuilds($l)!==''){$rest[]=['text'=>trim($l)]+$u;}}}
  $unfixed=self::lines($unfixed);$count=static fn(array $us,int $n)=>array_sum(array_map(static fn($u)=>count(CDCA_C2_Story::words($u['text'])),array_slice(array_values($us),0,$n)));
  $more=null;$room=max(self::ROOM_LEAST,self::ROOM-$count($affected,1)-$count($kinds('condition'),3)-$count($kinds('settings'),2)-$count($record,4)-$count($kinds('unaffected'),3)-$count($fixes,3)-$count($kinds('eol'),2)-$count($kinds('note'),2)-$count($work,8));foreach([$affected,$kinds('condition'),$kinds('settings'),$record,$kinds('done'),$kinds('unaffected'),$kinds('version'),$fixes,$table?$rest:(array_filter($record,static fn($u)=>str_contains($u['text'],'; fixed in '))?[]:$kinds('builds')),$withdrawn?[]:$kinds('pending'),$kinds('withdrawn'),$withdrawn?[]:$unfixed,$kinds('eol'),$kinds('note'),$kinds('howto'),$work,$work?[]:$kinds('no_workaround'),$kinds('recovery_step'),$kinds('check'),$kinds('advice'),array_map(static fn($u)=>['kind'=>'advice','low'=>true]+$u,$kinds('order')),$kinds('recovery'),$kinds('ioc')] as $units){$spent??=0;$n=0;
   foreach($units as $u){$kind=$u['kind'];foreach(self::pieces($u['text'],$limit) as $text){
    $numbers=static fn(string $t)=>array_unique(preg_match_all('~[0-9][0-9.]*~',$t,$k)?$k[0]:[]);
    $twin=(bool)array_filter($out,static fn($o)=>str_contains($o['text'],$text)||(!(in_array($kind,['unaffected','record','unfixed'],true)&&!preg_match('~[.!]$~u',$text))&&!array_diff($numbers($text),$numbers($o['text']))&&self::overlap($o['text'],$text)>=($o['kind']===$kind?0.6:0.85)));
    if($twin&&$kind!=='no_workaround'){continue;}
    $ok=$kind==='builds'||in_array($kind,['no_workaround','ioc','recovery'],true)||(count(CDCA_C2_Story::words($text))>=3&&CDCA_C2_Story_Rules::stepAllowed($text));
    $size=in_array($kind,['howto','advice','check','recovery_step','version'],true)?count(CDCA_C2_Story::words($text)):0;if($ok&&$size>0&&$room-$size<(isset($u['low'])?100:0)&&$spent>0){$ok=false;}
    if($ok&&$n<self::TOLD[$kind]){$room-=$size;$spent+=$size;$out[]=['id'=>'ST'.(count($out)+1),'kind'=>$kind,'text'=>$text,'source_id'=>$u['source_id'],'fragment_ids'=>$u['fragment_ids']];$n++;continue;}
    if(count(CDCA_C2_Story::words($text))<3){$left[]=['SHORT',$text];continue;}
    $left[]=[$ok?'LIMIT':'UNREADABLE',$text];CDCA_C2_Auto_Error::need(!in_array($kind,self::MUST,true),'VENDOR_STEP_LOST');if($size>0){$more??=['kind'=>'more','text'=>$text,'source_id'=>$u['source_id'],'fragment_ids'=>$u['fragment_ids']];}}}}
  CDCA_C2_Auto_Error::need($table||!$fixes||(bool)array_filter($out,static fn($o)=>in_array($o['kind'],['fix','builds','advice'],true)),'VENDOR_STEP_LOST');
  // A full advisory holds more than this page can carry over: links, examples, tables.
  if($more===null){foreach($s->sources as $i=>$src){if($src->role!=='vendor_advisory'||$src->content_truncated!==false||($extractions[$i]['policy']??'')===CDCA_C2_CNA::POLICY){continue;}$size=0;foreach($src->fragments as $f){$size+=$f->kind==='cve_metadata'||str_contains($f->locator,'#subject=')||str_contains($f->locator,'#template=')?0:count(CDCA_C2_Story::words($f->text));}
   if($size<250){continue;}foreach($src->fragments as $f){if($f->kind==='cve_metadata'||str_contains($f->locator,'#subject=')||str_contains($f->locator,'#template=')){continue;}$first=trim(explode("\n",trim($f->text))[0]);if($first!==''&&mb_strlen($first)<=$limit&&CDCA_C2_Story_Rules::stepAllowed($first)){$more=['kind'=>'more','text'=>$first,'source_id'=>$src->id,'fragment_ids'=>[$f->id]];break 2;}}}}
  if($more!==null){$out[]=['id'=>'ST'.(count($out)+1)]+$more;}
  return [$out,$left];
 }
 /** A sentence with a release and an instruction says more than "has released software updates". */
 private static function fixRank(string $text):int {return (preg_match('~[0-9]~',$text)?2:0)+(preg_match('~\b(?:upgrade|update|install|apply)\b~iu',$text)?1:0)-(mb_strlen($text)>600?1:0);}
 /** A long step in parts of whole lines or sentences; nothing is cut out. */
 private static function pieces(string $text,int $limit):array {
  if(mb_strlen($text)<=$limit){return [$text];}$out=[];$from=0;$last=0;preg_match_all('~\n|(?<=[.!?])\s~u',$text,$m,PREG_OFFSET_CAPTURE);$ends=array_column($m[0],1);$ends[]=strlen($text);
  foreach($ends as $end){if(mb_strlen(substr($text,$from,$end-$from))>$limit&&$last>$from){$out[]=trim(substr($text,$from,$last-$from));$from=$last;}$last=$end;}$out[]=trim(substr($text,$from));return array_values(array_filter($out,static fn($x)=>$x!==''&&mb_strlen($x)<=$limit));
 }
 public static function prepare(array $legacy,array $target,array $job,CDCA_C2_Config $config,CDCA_C2_Facts $facts,string $uuid,int $now,?array $topic=null): array {
  $run=static fn()=>self::prepareScoped($legacy,$target,$job,$config,$facts,$uuid,$now,$topic);return isset($legacy['c2_group'])?CDCA_C2_Facts::groupScope($run):$run();
 }
 private static function prepareScoped(array $legacy,array $target,array $job,CDCA_C2_Config $config,CDCA_C2_Facts $facts,string $uuid,int $now,?array $topic=null):array {
  $records=$legacy['c2_identity_records']??[];unset($legacy['c2_identity_records']);$family=null;foreach($legacy['c2_identity']??[] as $identity){$family??=$identity['selection']['family']??null;}$forms=CDCA_C2_Identity_Policy::productForms($target['product'],$family);
  foreach($legacy['c2_identity']??[] as $identity){if(($identity['selection']['vendor_confirmation_required']??false)!==true){continue;}$reason=$identity['selection']['reason'];$named=$reason===CDCA_C2_Identity_Policy::policy()['same_name']['reason'];$asked=$named||$reason==='VENDOR_RECORD_SCOPE';$confirmed=false;
   // One product: the same name in the record of this CVE settles it, whoever assigned the number.
   if(count($family['members']??[])<2){foreach($records as $r){if($r['cve']===($identity['cve']??$target['cve'])&&CDCA_C2_Identity_Policy::recordNames((string)$target['vendor'],$family['literal']??$target['product'],$r['affected'])){$confirmed=true;}}}
   foreach($confirmed||$named?[]:$legacy['evidence']['sources'] as $source){if(!isset($source['vendor_bulletin'])||($source['vendor_bulletin']['detector']['decision']??'')!=='clear'||($asked&&!isset($source['cna_record']))){continue;}foreach($legacy['evidence']['fragments'] as $f){if($f['source_id']===$source['id']&&($asked?$source['cna_record']['cve']===($identity['cve']??$target['cve']):in_array($identity['cve']??$target['cve'],CDCA_C2_Scope::cves($f['text']),true))&&(CDCA_C2_Identity_Policy::namesProduct($f['text'],$target['product'],$family)||(!$asked&&isset($source['cna_record'])&&count($family['members']??[])<2))){$confirmed=true;break 2;}}}CDCA_C2_Auto_Error::need($confirmed,$asked?'PRODUCT_IDENTITY_CONFLICT':'BULLETIN_SCOPE_UNVERIFIED');}
  foreach($legacy['evidence']['sources'] as $source){CDCA_C2_Auto_Error::need(!isset($source['cna_record'])||!CDCA_C2_CNA::waits($source['cna_record']['org_id']),'CNA_WAITS_FOR_WORKER');}
  $proofs=[];$units=[];$annotations=[];$omitted=[];$allowed=$legacy['c2_group']['cves']??($target['cve']===null?[]:[$target['cve']]);
  foreach($legacy['evidence']['sources'] as &$received){
   if(!isset($received['vendor_bulletin'])&&!isset($received['story_retrieval'])){continue;}
   if(($received['published']??null)!==null){continue;}$dates=[];
   foreach($legacy['evidence']['sources'] as $original){if(isset($original['vendor_bulletin'])||isset($original['story_retrieval'])||$original['url']!==$received['url']||($original['cves']??[])!==($received['cves']??[])){continue;}$date=$original['published']??null;if(is_string($date)&&preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/D',$date)){$dates[$date]=['research_item_id'=>$original['research_item_id'],'source_hash'=>$original['content_hash'],'field'=>'payload.published'];}}
   if(count($dates)===1){$received['published']=array_key_first($dates);$received['automatic_metadata_origin']=$dates[$received['published']];}
  }unset($received);
  // The joint name of a family is KEV's own product field; a contracted one is derived from it like the dateAdded wording.
  if($family!==null&&CDCA_C2_Identity_Policy::norm($family['literal'])!==CDCA_C2_Identity_Policy::norm($target['product'])){foreach($legacy['evidence']['sources'] as $source){if(($source['source']??'')==='kev'&&($source['active']??false)&&($source['kev_confirmed']??false)&&($source['cisa_original']['product']??null)===$family['literal']){$legacy['evidence']['fragments'][]=['source_id'=>$source['id'],'text'=>$target['vendor'].' '.$target['product'],'locator'=>'research.payload.cisa_original.product#template=kev-product-family/1','evidence_type'=>'official_excerpt','verification_status'=>'source_reported'];}}}
  foreach($legacy['evidence']['sources'] as $source){if(($source['source']??'')==='kev'&&($source['active']??false)&&($source['kev_confirmed']??false)&&is_string($source['cisa_notes_statement']??null)){$legacy['evidence']['fragments'][]=['source_id'=>$source['id'],'text'=>$source['cisa_notes_statement'],'locator'=>'research.payload.cisa_original.notes','evidence_type'=>'official_excerpt','verification_status'=>'source_reported'];}}
  $unverified=[];
  foreach($legacy['evidence']['sources'] as $i=>$source){
   $proof=self::proof($source,$target,$allowed,$records);if($proof['proof_verified']&&isset($source['story_registry_entry'])&&$proof['role']!=='vendor_advisory'){$legacy['evidence']['sources'][$i]['publisher']=$proof['organization'];$proof['publisher_origin']='owner_registry:'.$proof['registry_entry'];}$proofs[$source['id']]=$proof;
   // A KEV record belongs to its own cveID. "This vulnerability can be chained with CVE-..." costs that sentence, not the date, the deadline and the action.
   $record=$proof['proof']==='official_kev';
   if(!$proof['proof_verified']||(!$proof['scope_certain']&&!$record&&!isset($source['vendor_bulletin'])&&!isset($source['story_retrieval']))){$omitted[]=['source_id'=>$source['id'],'reason'=>$proof['scope_certain']?'ORIGIN_UNCERTAIN':'AMBIGUOUS_SCOPE'];if(!$proof['proof_verified']){$unverified[$source['id']]='ORIGIN_UNCERTAIN';}continue;}
   $foreignInSource=array_diff(CDCA_C2_Scope::cves($source['extracted_text']??$proof['text']),$allowed);
   $fs=array_values(array_filter($legacy['evidence']['fragments'],static fn($f)=>$f['source_id']===$source['id']));
   foreach($fs as $j=>$f){
    if($f['evidence_type']==='cve_metadata'){continue;}
    $pointer='/sources/'.$i.'/fragments/'.$j.'/text';$start=0;foreach($source['extraction']['version_atoms']??[] as $atom){if($atom['locator']===$f['locator']){$annotations[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$atom['start'],'end'=>$atom['end'],'kind'=>'version'];}}
    foreach($record&&array_diff(CDCA_C2_Scope::cves($f['text']),$allowed)&&!str_contains($f['text'],"\n")?preg_split('/(?<=[.!?]) (?=\S)/u',$f['text']):explode("\n",$f['text']) as $text){$len=mb_strlen($text);$end=$start+$len;$foreign=array_diff(CDCA_C2_Scope::cves($text),$allowed);$owned=$record||in_array($f['locator'],$source['extraction']['target_locators']??[],true);$ambiguous=$foreignInSource&&!$owned&&!CDCA_C2_Scope::cves($text)&&!CDCA_C2_Identity_Policy::namesProduct($text,$target['product'],$family);foreach(isset($source['cna_record'])?[]:($legacy['c2_excluded_products']??[]) as $foreignProduct){/* the vendor's own record of this CVE lists only products of this CVE */if(preg_match('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($foreignProduct,'~').'(?![\p{L}\p{M}\p{N}_])~iu',$text)){$ambiguous=true;}}
     if(trim($text)===''||$len>12000||$foreign||$ambiguous||CDCA_C2_CNA::debug($text)){$omitted[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$start,'end'=>$end,'reason'=>$foreign?'FOREIGN_CVE':(CDCA_C2_CNA::debug($text)?'DEBUG_OUTPUT':'AMBIGUOUS_SCOPE')];$start=$end+1;continue;}
     // Pack only byte-contiguous accepted lines of the same original field.
     // Excluded/blank lines break the run; no source text or scope decision is added.
     $last=array_key_last($units);if($last!==null&&$units[$last]['source_id']===$source['id']&&$units[$last]['pointer']===$pointer&&$units[$last]['end']+1===$start&&$end-$units[$last]['start']<=12000){$units[$last]['end']=$end;}else{$units[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$start,'end'=>$end,'reviewed_cves'=>$target['cve']===null?[]:$allowed,'reviewed_products'=>[$target['product']]];}
     // Only exact known target/vendor names and numeric version atoms. No capital-word guessing.
     foreach(array_unique(array_merge($forms,[$target['vendor'],CDCA_C2_Story_Derivation::product($target['vendor'],$target['product'])],$source['extraction']['names']??[],array_merge(...array_map(static fn($v)=>array_column($v['aliases'],'value'),$legacy['c2_identity']??[])))) as $name){
      if(!is_string($name)||$name===''){continue;}preg_match_all('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($name,'~').'(?![\p{L}\p{M}\p{N}_])~iu',$text,$hits,PREG_OFFSET_CAPTURE);
      foreach($hits[0] as [$literal,$offset]){$a=$start+mb_strlen(substr($text,0,$offset));$annotations[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$a,'end'=>$a+mb_strlen($literal),'kind'=>'name','name_type'=>$name===$target['vendor']?'company':'product'];}
     }
     foreach(self::versions($text) as [$literal,$offset]){$a=$start+mb_strlen(substr($text,0,$offset));$annotations[]=['source_id'=>$source['id'],'pointer'=>$pointer,'start'=>$a,'end'=>$a+mb_strlen($literal),'kind'=>'version'];}
     $start=$end+1;
    }
   }
  }
  [$units,$annotations]=self::resolvable($legacy,$units,$annotations,$facts,$omitted);
  $prepared=CDCA_C2_Scope::prepare($legacy,['target'=>$target,'group_cves'=>$allowed,'units'=>$units,'annotations'=>$annotations,'assessment_mode'=>'automatic','unverified_sources'=>$unverified]+($family!==null?['product_family'=>$family]:[]));
  $base=CDCA_C2_Input::build($job,$prepared,$config,CDCA_C2_Schema::projection(isset($legacy['c2_group'])?'2.5':'2.4'),$facts,$uuid,$now,$prepared['c2_scope']['annotations']);$s=$base->evidence_snapshot;
  $support=['policy'=>'c2-article-support/2','context_key'=>null,'allowed_formats'=>['news_brief'],'paragraph_support'=>[],'attack_step_support'=>[],'affected_rows'=>[],'why_support'=>[],'how_to_check_support'=>[],'action_support'=>[],'cloud_action_state'=>'not_cloud','allowed_cover_hints'=>[],'omissions'=>[['id'=>'U1','topic'=>'number of affected deployments','sources_reviewed'=>array_map(static fn($source)=>$source->id,$s->sources)]]];$origins=[];$sources=[];$hasMechanism=false;$hasAction=false;$hasHappened=false;$isKev=false;$v2=isset($legacy['c2_group']);$extractions=[];$rows=[];$vendorText=[];
  foreach($s->sources as $index=>$source){$old=$prepared['evidence']['sources'][$index];$p=$proofs[$old['id']]??null;
   // Scope remaps IDs; resolve by immutable content hash plus original URL, never ordinal assumptions.
   foreach($proofs as $candidate){if($candidate['content_sha256']===($old['content_hash']??null)&&$candidate['url']===$old['url']){$p=$candidate;break;}}
   CDCA_C2_Auto_Error::need($p!==null&&$p['proof_verified'],'ORIGIN_UNCERTAIN');$selectedText=implode("\n",array_column(array_filter($prepared['evidence']['fragments'],static fn($f)=>$f['source_id']===$old['id']),'text'));$p['scope_certain']=!array_diff(CDCA_C2_Scope::cves($selectedText),$allowed);$source->role=$p['role'];$source->origin=(object)['reviewed'=>true,'original_reporting'=>in_array($p['proof'],CDCA_C2_Auto_Policy::data()['proofs'],true),'registry_entry'=>$p['registry_entry'],'independence_group'=>$p['organization'],'report_id'=>$p['report_id'],'derived_from_report_ids'=>[]];$origins[$source->id]=(array)$source->origin;
   $v=array_intersect_key($p,array_flip(['source_id','organization','report_id','proof','proof_verified','role','content_truncated','scope_certain','derived_from','text']));$v['source_id']=$source->id;$v['content_truncated']=$source->content_truncated;$sources[]=$v;
   if($source->role==='cisa_kev'){$isKev=true;}
   $kindRows=isset($old['cna_record'])?'record':(($old['extraction']['rows_from']??'')==='product-tree'?'tree':'bulletin');
   if($source->role==='vendor_advisory'&&in_array($old['extraction']['policy']??null,['c2-mitel-text/1','c2-barracuda-text/1','c2-bulletin-text/1',CDCA_C2_CNA::POLICY],true)){foreach($old['extraction']['affected_rows']??[] as $row){foreach($source->fragments as $fragment){if((isset($row['line'])?str_contains($fragment->text,$row['line']):str_starts_with($fragment->locator,$row['locator']))&&str_contains($fragment->text,$row['component'])&&str_contains($fragment->text,$row['vulnerable'])&&str_contains($fragment->text,$row['fixed'])){$rows[$kindRows][]=['component'=>$row['component'],'vulnerable'=>$row['vulnerable'],'fixed'=>$row['fixed'],'source_id'=>$source->id,'fragment_ids'=>[$fragment->id]];break;}}}}
   $extractions[$index]=$old['extraction']??[];if(count(array_filter($rows[$kindRows]??[],static fn($r)=>$r['source_id']===$source->id))!==count($old['extraction']['affected_rows']??[])){$rows[$kindRows]=array_values(array_filter($rows[$kindRows]??[],static fn($r)=>$r['source_id']!==$source->id));}
   if($source->role==='vendor_advisory'){$vendorText[]=$old['extracted_text']??'';}
   foreach($source->fragments as $fragment){$u=['source_id'=>$source->id,'fragment_ids'=>[$fragment->id]];
    if(!$v2&&$fragment->kind!=='cve_metadata'&&mb_strlen($fragment->text)>=60&&count($support['paragraph_support'])<3){$support['paragraph_support'][]=$u;$hasHappened=true;}
    if(!$v2&&CDCA_C2_Story_Derivation::mechanism($source->role,$source->content_truncated,$fragment->text)){$hasMechanism=true;}
    if($source->role==='vendor_advisory'&&self::saysHowToCheck($fragment->text)&&count($support['how_to_check_support'])<8){$support['how_to_check_support'][]=['id'=>'HC'.(count($support['how_to_check_support'])+1),'text'=>mb_substr($fragment->text,0,4000)]+$u;}
    if(!$v2&&CDCA_C2_Story_Derivation::directive($source,$fragment)){$hasAction=true;if(count($support['action_support'])<8){$support['action_support'][]=['id'=>'AC'.(count($support['action_support'])+1),'text'=>mb_substr($fragment->text,0,4000)]+$u;}}
   }
  }
  // One table from one kind of source; a table over the contract limit is left out whole.
  // The record of the vendor says where a branch begins and names a product once, the product tree lists every package: it fills a gap only.
  foreach(($rows['bulletin']??$rows['record']??[])?:($rows['tree']??[]) as $row){$support['affected_rows'][]=['id'=>'VR'.(count($support['affected_rows'])+1)]+$row;}
  // Over the contract limit, or an affected range that holds a release the same vendor names as fixed (only the frozen
  // passages count: a page about many CVEs names other fixes, too): no table at all.
  $torn=CDCA_C2_Story_Rules::rowsContradict($support['affected_rows'],CDCA_C2_Story_Rules::vendorTexts($s));$mixed=$torn&&!isset($rows['bulletin'])&&CDCA_C2_Story_Rules::rowsContradict($support['affected_rows']);if(count($support['affected_rows'])>40||$torn){$support['affected_rows']=[];}
  if($v2){[$about,$actions,$background]=self::passages($s,$extractions,$allowed);
   foreach($about as [$src,$f]){$support['attack_step_support'][]=['id'=>'AS'.(count($support['attack_step_support'])+1),'text'=>mb_substr($f->text,0,4000),'source_id'=>$src->id,'fragment_ids'=>[$f->id]];}
   foreach($actions as [$src,$f]){$support['action_support'][]=['id'=>'AC'.(count($support['action_support'])+1),'text'=>mb_substr($f->text,0,4000),'source_id'=>$src->id,'fragment_ids'=>[$f->id]];}
   // NVD usually repeats the vendor's own description: told twice, it only gets worse.
   $background=array_filter($background,static fn($p)=>!array_filter($about,static fn($q)=>self::overlap($q[1]->text,$p[1]->text)>=0.6));
   foreach(array_merge(array_slice($about,0,1),$background) as [$src,$f]){$support['paragraph_support'][]=['source_id'=>$src->id,'fragment_ids'=>[$f->id]];}
   // Said to be unknown only when no official text, selected or not, speaks of a fix next to a number.
   if(!$support['affected_rows']&&$vendorText&&!preg_match('~'.CDCA_C2_Story_Rules::data()['fixed_versions']['undecided_pattern'].'~iu',preg_replace('/\s+/u',' ',implode(' ',$vendorText)))){$support['omissions'][]=['id'=>'U2','topic'=>'fixed versions','sources_reviewed'=>array_map(static fn($source)=>$source->id,$s->sources)];}
   [$support['step_support'],$left]=self::steps($s,$extractions,(bool)$support['affected_rows'],$torn&&!$mixed,$mixed,' '.implode(' ',array_column($support['affected_rows'],'fixed')));
   if(array_filter($support['step_support'],static fn($u)=>in_array($u['kind'],['fix','builds'],true))){$support['omissions']=array_values(array_filter($support['omissions'],static fn($u)=>$u['id']!=='U2'));}
   $hasMechanism=$hasHappened=(bool)$about;$hasAction=(bool)$actions;}
  if($support['affected_rows']){$hasAction=true;} // as story_support counts it: a literal fixed release is the action
  $s->topic=CDCA_C2_JSON::object($topic??['kind'=>'cve','primary_cve'=>$target['cve'],'product'=>CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']),'vendor_id'=>mb_strtolower($target['vendor']),'subject_key'=>$target['cve']]);
  foreach(CDCA_C2_Context31::registry()['records'] as $record){if(in_array($s->topic->product,$record['reviewed_target_aliases'],true)){$support['context_key']=$record['key'];CDCA_C2_Context31::append($s,$record['key'],$facts);$context=end($s->sources);foreach($context->fragments as $fragment){if(in_array($context->context_provenance->field_map->{$fragment->id},['check_version','check_exposure'],true)&&count($support['how_to_check_support'])<8){$support['how_to_check_support'][]=['id'=>'HC'.(count($support['how_to_check_support'])+1),'text'=>mb_substr($fragment->text,0,4000),'source_id'=>$context->id,'fragment_ids'=>[$fragment->id]];}}break;}}
  $support['allowed_cover_hints']=$isKev?['exploited']:(($support['context_key']!==null&&str_contains(strtolower(implode(' ',array_map(static fn($f)=>$f->text,$context->fragments))),'web'))?['web']:[]);$popular=false;$scores=[];
  foreach(CDCA_C2_Story::data('popular-products')['products'] as $row){if($row['vendor_id']===mb_strtolower($target['vendor'])){foreach($row['aliases'] as $alias){if(mb_strtolower($alias)===mb_strtolower(CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']))){$popular=true;}}}}
  foreach($s->sources as $src){if($src->role==='nvd'){foreach($src->fragments as $fragment){$scores=array_merge($scores,CDCA_C2_Story_Derivation::scores($fragment->text));}}}
  foreach($prepared['evidence']['sources'] as $source){if(($source['source']??'')==='nvd'){$scores=array_merge($scores,CDCA_C2_Auto_Policy::explicitScores($source));}}
  $reason=CDCA_C2_Auto_Policy::blueprint($sources,$popular,$scores);

  // No heuristic escalation from feed priority, unknown publisher or importance claims.
  $assessment=CDCA_C2_Auto_Policy::assess(['identity_certain'=>true,'blueprint_reason'=>$reason,'importance_approved'=>false,'happened'=>$hasHappened,'mechanism'=>$hasMechanism,'action'=>$hasAction,'sources'=>$sources]);
  $audit=$prepared['c2_scope']['audit'];$audit['assessment']=$assessment;$audit['blueprint_support']=['reason'=>$reason,'popular_product'=>$popular,'verified_nvd_scores'=>array_values(array_unique($scores))];$audit['proofs']=array_values(array_map(static function($p){unset($p['text']);return $p;},$proofs));$audit['automatic_exclusions']=$omitted;$audit['steps_left_out']=array_map(static fn($x)=>['reason'=>$x[0],'text_sha256'=>hash('sha256',$x[1])],$left??[]);$audit['identity']=$legacy['c2_identity']??null;$audit['bulletin_group']=$legacy['c2_group']??null;
  $prepared['c2_scope']['audit']=$audit;$prepared['c2_scope']['audit_sha256']=CDCA_C2_JSON::hash(CDCA_C2_JSON::object($audit));
  if($assessment['decision']!=='article'){return ['assessment'=>$assessment,'prepared'=>null];}
  $product=CDCA_C2_Story_Derivation::product($target['vendor'],$target['product']);$vendor=mb_strtolower($target['vendor']);
  $prepared['c2_plan31']=['topic'=>$topic??['kind'=>'cve','primary_cve'=>$target['cve'],'product'=>$product,'vendor_id'=>$vendor,'subject_key'=>$target['cve']],'admission'=>['decision'=>'article','reasons'=>[$reason],'independent_groups'=>$assessment['independent_groups']],'article_support'=>$support,'origins'=>$origins];
  if(isset($legacy['c2_group'])){$prepared['c2_group']=$legacy['c2_group'];}return ['assessment'=>$assessment,'prepared'=>$prepared];
 }
}
