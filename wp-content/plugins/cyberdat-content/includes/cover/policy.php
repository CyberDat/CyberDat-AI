<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Presentation facts are read from a server-validated document and its immutable snapshot, never a scene/prompt. */
final class CDCA_Cover_Policy {
 public const REVISION='c2-cover/5';
 public const LOGO_RULE='Official logos in their original colors and aspect ratio. A mark of one color that cannot be seen on the dark cover is drawn in white; a mark of several colors is never recolored. Small editorial identification badge only; never advertising, endorsement or promotion of CyberDat.';
 public static function need(bool $ok,string $code): void {if(!$ok){throw new RuntimeException($code);}}
 public static function line(string $s): string {self::need(mb_check_encoding($s,'UTF-8')&&mb_strlen($s)<=60&&trim($s)!==''&&!preg_match('/[\p{C}\r\n<>]|…|\.{3}/u',$s),'COVER_LINE_INVALID');return trim($s);}
 public static function documentLine(array $doc,string $product,array $snapshot=[]): string {
  if(($doc['schema']??'')==='cyberdat-ai-news-document/1'){try{return self::line($doc['cover_line']??'');}catch(RuntimeException $e){return '';}}
  if(empty($doc['_story_profile'])){return self::prefill($doc['headline_hook'],$product,$snapshot);}
  $text=$doc['cover_line']??$doc['headline_hook'];if(!is_string($text)){return '';}
  if(class_exists('CDCA_C2_Story',false)){$text=CDCA_C2_Story::plainTitle($text,$snapshot['story_support']['facts']??[]);}
  else{if(str_contains($text,'{{')){return '';}$text=trim(preg_replace('/\[[1-9][0-9]?\]/','',$text));}
  try{return self::line($text);}catch(RuntimeException $e){return '';}
 }
 /** Plain word-boundary fallback for legacy callers; never manufacture ellipses. */
 public static function shorten(string $s,int $max): string {$s=trim(preg_replace('/\[[0-9]+\]/u','',$s));if(mb_strlen($s)<=$max){return $s;}$part=mb_substr($s,0,$max+1);$cut=mb_strrpos($part,' ');return $cut===false?'':rtrim(mb_substr($part,0,$cut),' ,;:-');}
 public static function prefill(string $headline,string $product,array $snapshot=[]): string {
  $aliases=[$product];foreach($snapshot['fact_ledger']??[] as $fact){if(($fact['kind']??'')!=='name'){continue;}$names=array_merge([$fact['canonical']??''],$fact['aliases']??[]);foreach($names as $n){if(mb_strtolower($n)===mb_strtolower($product)){$aliases=array_merge($aliases,$names);break;}}}
  // Only an explicitly declared acronym in the frozen product context is eligible for removal.
  foreach($snapshot['sources']??[] as $source){if(($source['role']??'')!=='cyberdat_context'){continue;}foreach($source['fragments']??[] as $f){if(preg_match('/'.preg_quote($product,'/').'\s*\(([A-Z][A-Z0-9-]{1,14})\)/u',$f['text']??'',$m)){$aliases[]=$m[1];}}}
  $aliases=array_values(array_unique(array_filter($aliases)));usort($aliases,static fn($a,$b)=>mb_strlen($b)<=>mb_strlen($a));$line=trim(preg_replace('/\[[0-9]+\]/u','',$headline));
  foreach($aliases as $alias){$next=preg_replace('/^(?:the\s+)?'.preg_quote($alias,'/').'(?![\p{L}\p{N}_])(?:\s*[:—–-]\s*|\s+)/iu','',$line,1,$n);if($n){$line=$next;break;}}
  if(mb_strlen($line)>60){$line=preg_replace('/\badministrative\b/iu','admin',$line);}
  $line=trim($line);if($line===''){return '';}$line=mb_strtoupper(mb_substr($line,0,1)).mb_substr($line,1);
  // A longer claim needs a human rewrite, rather than a silently incomplete sentence.
  return mb_strlen($line)<=60&&!preg_match('/…|\.{3}/u',$line)?$line:'';
 }
 /** The name on the picture. facts['product'] stays the name of the evidence: the logo and the line are found by it. */
 public static function title(array $facts): string {return $facts['title']??$facts['product'];}
 /**
  * "MF" of PaperCut is "PaperCut MF". The name stays alone when it carries its company already ("Grafana" of Grafana Labs, "Argo CD" of
  * argoproj, "Ruby on Rails" of Rails) or starts with another company that has an approved logo ("VMware vCenter" of Broadcom).
  */
 public static function fullName(string $vendor,string $product,array $catalogue=[]): string {
  $product=trim($product);$vendor=trim(preg_replace('/^The\s+|(?:[\s,]+(?:Software Foundation|Foundation|'.CDCA_Logo_Brands::LEGAL.'))+\.?$/iu','',trim($vendor)));$words=static fn(string $s)=>preg_split('/[^\p{L}\p{N}]+/u',mb_strtolower($s),-1,PREG_SPLIT_NO_EMPTY);
  $of=$words($vendor);$in=$words($product);if(!$of||!$in||in_array($of[0],$in,true)||str_starts_with(implode('',$in),$of[0])||mb_strlen($in[0])>2&&str_starts_with(implode('',$of),$in[0])){return $product;}
  $parts=preg_split('/\s+/u',$product);for($n=min(3,count($parts));$n>0;--$n){$v=CDCA_Logo_Library::find($catalogue,implode(' ',array_slice($parts,0,$n)));if(($v['logo']['status']??'')==='approved'){return $product;}}
  return $vendor.' '.$product;
 }
 public static function versions(array $fixed,string $product): array {
  $versions=[];foreach($fixed as $value){$literal=preg_replace('/(?<![\p{L}\p{N}])'.preg_quote($product,'/').'(?![\p{L}\p{N}.])/iu','',(string)$value);if(preg_match('/\b(?:not|no|none|unknown|unavailable|unfixed)\b/iu',$literal)){continue;}if(preg_match('/^\s*v?([0-9]+)\s*$/D',$literal,$m)){$versions[]=$m[1];continue;}
   preg_match_all('/(?<![\p{L}\p{N}_.])v?([0-9]+(?:\.[0-9]+){1,5}(?:[-+][0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?)(?![\p{L}\p{N}_.+-])/u',$literal,$m);foreach($m[1] as $v){$versions[]=$v;}
  }return array_values(array_unique($versions));
 }
 public static function facts(array $doc,array $snap): array {
  if(($doc['schema']??'')==='cyberdat-ai-news-document/1'){self::need(class_exists('CDCA_AI_Document',false),'COVER_DOCUMENT');return CDCA_AI_Document::cover($doc);}
  if(in_array($doc['schema']??'',['cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8'],true)){$doc=cdca_story_cover_document($doc,$snap);}
  self::need(in_array($doc['schema']??'',['cyberdat-content-document/3','cyberdat-content-document/4'],true),'COVER_DOCUMENT');$f=$doc['key_facts'];$primary=$f['cve']??null;$sources=[];foreach($snap['sources']??[] as $s){$sources[$s['id']]=$s;}$chips=[];$basis=$snap['admission']['basis']??[];
  if(($f['status']??'')==='known_exploited'&&array_filter($sources,static fn($s)=>($s['role']??'')==='cisa_kev')){$chips[]=['kind'=>'kev','text'=>'ACTIVELY EXPLOITED','basis'=>'frozen CISA KEV'];}
  foreach($basis as $b){if(($b['reason']??'')==='ZERO_DAY'&&isset($sources[$b['source_id']])&&in_array($sources[$b['source_id']]['role'],['vendor_advisory','cert_advisory','cisa_kev','researcher'],true)&&($b['fragment_ids']??[])){$chips[]=['kind'=>'zero_day','text'=>'ZERO-DAY','basis'=>$b];break;}}
  if(is_array($f['fixed_in']??null)&&$f['fixed_in']){$versions=!empty($f['fixed_whole'])?array_values($f['fixed_in']):self::versions($f['fixed_in'],(string)$f['product']);if($versions){$chips[]=['kind'=>'fix','text'=>'FIX: '.implode(' · ',$versions),'versions'=>$versions,'basis'=>$f['fixed_in']];}}
  // Only an explicit CVSS score at a number-ledger location in an official frozen source. Ambiguity => omit.
  $scores=[];foreach($snap['fact_ledger']??[] as $fact){if(($fact['kind']??'')!=='number'){continue;}foreach($fact['locations']??[] as $loc){$s=$sources[$loc['source_id']]??null;if(!$s||!in_array($s['role'],!empty($doc['_story_profile'])?['nvd']:['nvd','vendor_advisory','cert_advisory'],true)){continue;}$bits=explode('/',$loc['pointer']??'');$i=array_search('fragments',$bits,true);$fragment=$i!==false?($s['fragments'][(int)($bits[$i+1]??-1)]??null):null;$t=$fragment['text']??'';if(preg_match_all('/\bCVSS(?:\s+v?[234](?:\.[0-9])?)?(?:\s+(?:base\s+)?score)?\s*[:=]?\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)\b/i',$t,$m)){foreach($m[1] as $score){$literal=mb_substr($t,(int)$loc['start'],(int)$loc['end']-(int)$loc['start']);if(trim($literal)===$score){$scores[$score]=$loc;}}}}}
  if(count($scores)===1){$score=(string)array_key_first($scores);$chips[]=['kind'=>'cvss','text'=>'CVSS '.$score,'basis'=>$scores[$score]];}
  return ['product'=>(string)($f['product']??''),'primary_cve'=>$primary,'vendor'=>(string)($snap['scope']['target']['vendor']??''),'chips'=>$chips];
 }
}
