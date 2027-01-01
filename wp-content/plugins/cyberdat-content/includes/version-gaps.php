<?php
/**
 * What the version table lost on its way from the source to the page (owner 01.01.2027): a branch of the vendor's record that no row
 * names, a fix the vendor put into the title of its bulletin, a pointer to a document, a release called both open and safe.
 *
 * Everything comes from the frozen material of the article; nothing is fetched and no release is ever made up. The rules are about how
 * sources write, never about a vendor. An article that was approved before these rules keeps the table that was approved:
 * cdca_version_rules() decides, and the frozen payload of a publication carries the answer.
 */
defined('ABSPATH') || exit;
const CDCA_VERSION_RULES=2;
/** How the cell of a fix begins when the sources contradict each other. It is no release: not beside the text, not on the cover. */
const CDCA_VERSION_DISPUTE='Sources disagree';
/** What the page says where no release has the fix. The text of an article may point to "the rows marked" so: a cell that knows where to look keeps the words. */
const CDCA_VERSION_NONE='No fix named';
/** The rules for the table of this article as it stands now: 1 for what was approved before the day they came, else the present ones. */
function cdca_version_rules($store,int $job): int {
 if(!function_exists('get_option')||!method_exists($store,'now')){return CDCA_VERSION_RULES;}
 $since=(int)get_option('cdca_version_rules_since',0);if($since<1){$since=(int)$store->now();add_option('cdca_version_rules_since',$since,'',false);}
 if($store->db->get_var($store->db->prepare("SELECT status FROM {$store->p}jobs WHERE id=%d",$job))!=='approved'){return CDCA_VERSION_RULES;}
 $at=(int)$store->db->get_var($store->db->prepare("SELECT MAX(created) FROM {$store->p}events WHERE job_id=%d AND new_status='approved' AND old_status<>'approved'",$job));
 return $at>=$since?CDCA_VERSION_RULES:1;
}
/** @param list<array{component:string,vulnerable:string,fixed:string}> $rows the table as a reader sees it */
function cdca_version_gaps(array $rows,array $snapshot): array {
 if(($snapshot['version_table']??1)!==CDCA_VERSION_RULES){return $rows;}$vendor=trim((string)($snapshot['scope']['target']['vendor']??''));
 $said=['record'=>[],'bulletin'=>[],'other'=>[]];foreach($snapshot['sources']??[] as $s){if(!in_array($s['role']??'',['vendor_advisory','nvd'],true)){continue;}$lines=[];$text=[];foreach($s['fragments']??[] as $f){if(str_contains((string)($f['locator']??''),'#template=cna-affected/')){array_push($lines,...explode("\n",(string)$f['text']));}else{$text[]=(string)($f['text']??'');}}
  if($lines){array_push($said['record'],...$lines);}$said[($s['role']==='vendor_advisory'&&!isset($s['cna_record']))?'bulletin':'other'][]=['title'=>(string)($s['title']??''),'text'=>implode("\n",$text)];}
 if($rows){$rows=cdca_version_unlisted($rows,$said['record']);}
 $all=array_column([...$said['bulletin'],...$said['other']],'text');$product=trim((string)($snapshot['story_support']['product']??''));
 foreach($rows as $i=>$r){
  // "KB467817" is a document that tells how, not a release.
  if(preg_match('/^KB[0-9]{5,9}$/D',$r['fixed'])){$rows[$i]['fixed']='see '.$r['fixed'].($vendor!==''?' of '.$vendor:'');continue;}
  if(!preg_match('/[0-9]/',$r['vulnerable'])&&!preg_match('/[0-9]/',$r['fixed'])){$rows[$i]=cdca_version_announced($r,$said['bulletin'],$product);continue;}
  if($r['fixed']!==''){continue;}
  $rows[$i]['fixed']=cdca_version_elsewhere($r,$all,$vendor);if($rows[$i]['fixed']!==''){continue;}
  $last=preg_match('/(?:^|\bthrough )(v?[0-9]+(?:\.[0-9]+)+[0-9A-Za-z.+_-]*)$/D',$r['vulnerable'],$m)?$m[1]:'';
  if($last!==''&&cdca_version_as_fix($last,$all)){$rows[$i]['fixed']=CDCA_VERSION_DISPUTE.": $last is named as affected and as fixed";}
 }
 return $rows;
}
/** "16.1.0", "5.x", "2024.Q1.3": what names a release or a branch, and the branch it belongs to. */
function cdca_version_tokens(string $s): array {preg_match_all('/(?<![\p{L}\p{N}.])v?([0-9]+(?:\.(?:Q?[0-9]+|[xX*]))*)/u',$s,$m);return $m[1];}
function cdca_version_branch(string $v): string {return mb_strtolower(implode('.',array_slice(array_values(array_filter(explode('.',$v),static fn($x)=>!in_array($x,['x','X','*'],true))),0,2)));}
/** The tail of a name that is a version: "Apache Tomcat 11.0.x" is Apache Tomcat. */
function cdca_version_bare(string $component): string {return trim((string)preg_replace('/\s+(?:version\s+)?v?[0-9][0-9A-Za-z.*]*$/iu','',$component));}
/**
 * Every affected line of the vendor's record has a row. A branch without one is added in the words of the record; without a fix in it the
 * page says "No fix named". A bulletin may cut the same releases in another way, so only a branch no row speaks of is missing.
 */
function cdca_version_unlisted(array $rows,array $lines): array {
 $words=static fn(string $s)=>preg_split('/[^\p{L}\p{N}]+/u',mb_strtolower($s),-1,PREG_SPLIT_NO_EMPTY);$told=[];foreach($rows as $r){foreach(cdca_version_tokens($r['component'].' | '.$r['vulnerable']) as $v){$told[cdca_version_branch($v)]=true;}if(preg_match('/\ball versions\b|\b(?:before|and earlier|and older)\b/u',$r['vulnerable'])&&count(cdca_version_tokens($r['vulnerable']))<2&&!preg_match('/[0-9]/',$r['component'])){$told['*']=true;}}
 // A row that is open downwards ("before 26.0.3") speaks of every older branch.
 if(isset($told['*'])){return $rows;}
 foreach($lines as $line){if(!preg_match('/^([^:\n]{2,200}): affected (.+?)(?:; fixed in (.+?))?\.?$/Du',trim($line),$m)){continue;}$range=cdca_version_words($m[2]);$tokens=cdca_version_tokens($range);if(!$tokens){continue;}
  $list=!preg_match('/\b(?:before|through|later|earlier)\b/u',$range);$open=array_filter($tokens,static fn($v)=>!isset($told[cdca_version_branch($v)])&&!array_filter(array_keys($told),static fn($t)=>str_starts_with((string)$t,cdca_version_branch($v).'.')||str_starts_with(cdca_version_branch($v),$t.'.')));
  if($list?!$open:count($open)<count($tokens)){continue;}
  $name=$m[1];$mine=$words($name);foreach($rows as $r){$bare=cdca_version_bare($r['component']);if(!array_diff($mine,$words($bare))){$name=$bare;break;}}
  $rows[]=['component'=>$name,'vulnerable'=>$list&&count($open)<count($tokens)?implode(', ',$open):$range,'fixed'=>cdca_version_words($m[3]??'',true)];foreach($open as $v){$told[cdca_version_branch($v)]=true;}
 }
 return $rows;
}
/** Whether an official text tells to install this very release: "upgrade to version ... 9.0.81 onwards ... which fix the issue". */
function cdca_version_as_fix(string $version,array $texts): bool {
 $v='(?<![\p{L}\p{N}.])v?'.preg_quote(ltrim($version,'v'),'/').'(?![\p{L}\p{N}]|\.[0-9])';
 foreach($texts as $t){foreach(preg_split('/(?<=[.!?])\s+(?=\p{Lu})|\n\s*\n/u',preg_replace('/[ \t]+/',' ',$t)) as $sentence){
  // The order comes first, the release after it, and nothing between the two speaks of what is affected.
  if(!preg_match('/\b(?:(?:upgrad|updat)\w*\b[^.:;]{0,20}?\bto\b|(?:fixed|patched|resolved|corrected) in\b)(.*)$/iusD',$sentence,$m)){continue;}$rest=preg_split('/:|\b(?:affect|vulnerab|impact)\w*/iu',$m[1])[0];
  $rest=preg_replace('/\b(?:through|before|prior to|up to|until|earlier than|from|between)\s+(?:version\s+)?'.$v.'/iu','',$rest);if(preg_match('/'.$v.'(?!\s+(?:and|or) (?:earlier|prior|below|older))/u',$rest)){return true;}}}
 return false;
}
/** "X 3.0: fixed in KB463501", "X 9.0.x: affected (see advisory for remediation)": the fix stands in a document of the vendor. The same answer for every release of the row, or none. */
function cdca_version_elsewhere(array $row,array $texts,string $vendor): string {
 $of=$vendor!==''?' of '.$vendor:'';$found=[];$tokens=cdca_version_tokens($row['vulnerable']);if(!$tokens){return '';}
 foreach($tokens as $v){$answer='';foreach($texts as $t){if(preg_match('/'.str_replace(' ','\s+',preg_quote($row['component'],'/')).'\s+(?:versions?\s+)?v?'.preg_quote($v,'/').'\s*:\s*(?:fixed in (KB[0-9]{5,9})\b|affected \(see (?:the |vendor )?advisory\b)/iu',$t,$m)){$answer=CDCA_VERSION_NONE.', see '.(isset($m[1])&&$m[1]!==''?$m[1]:'the advisory').$of;break;}}$found[$answer]=true;}
 return count($found)===1?(string)array_key_first($found):'';
}
/**
 * "X 9.3.3 / 9.0.13 / 8.8.9 Released" above a text that says flaws were fixed: the title of the bulletin is where it names the releases.
 * Only for a row that knows no version at all, and only when every release stands in the title beside the product.
 */
function cdca_version_announced(array $row,array $bulletins,string $product): array {
 if($product===''){return $row;}$n='v?[0-9]+(?:\.[0-9]+)+';$name=str_replace(' ','\s+',preg_quote($product,'/'));$end='(?![\p{L}\p{N}]|\.[0-9])';
 foreach($bulletins as $b){
  if(!preg_match('/'.$name.'\s+(?:versions?\s+)?('.$n.'(?:\s*(?:\/|,|&|\band\b)\s*(?:and\s+)?'.$n.')*)'.$end.'\s*(?:has been |have been |is |are |now )*(?:released|available)\b/iu',$b['title'],$m)||!preg_match('/\bvulnerabilit\w+\b[^.]{0,80}\b(?:fixed|resolved|addressed|patched|corrected)\b|\b(?:fixed|resolved|addressed|patched|corrected)\b[^.]{0,80}\bvulnerabilit/iu',$b['text'])){continue;}
  preg_match_all('/'.$n.'/u',$m[1],$fixed);$out=$row;$out['fixed']=implode(', ',array_unique($fixed[0]));
  // Who is meant: "if you use X 5.1 and later, upgrade".
  foreach(preg_split('/(?<=[.!?])\s+(?=\p{Lu})|\n/u',$b['text']) as $sentence){if(preg_match('/'.$name.'\s+(?:versions?\s+)?('.$n.'\s+(?:and|or)\s+(?:later|newer|above|earlier|older|prior|below))\b/iu',$sentence,$k)&&preg_match('/\b(?:upgrad|updat|affect|vulnerab)/iu',$sentence)){$out['vulnerable']=preg_replace('/\s+/u',' ',$k[1]);break;}}
  return $out;
 }
 return $row;
}
