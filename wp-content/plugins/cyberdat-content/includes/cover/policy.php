<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Presentation facts are read from a server-validated document and its immutable snapshot, never a scene/prompt. */
final class CDCA_Cover_Policy {
 public const REVISION='c2-cover/1';
 public const LOGO_RULE='Official unmodified logos only. Preserve original colors and aspect ratio. Small editorial identification badge only; never advertising, endorsement or promotion of CyberDat.';
 public static function need(bool $ok,string $code): void {if(!$ok){throw new RuntimeException($code);}}
 public static function line(string $s): string {self::need(mb_check_encoding($s,'UTF-8')&&mb_strlen($s)<=60&&trim($s)!==''&&!preg_match('/[\p{C}\r\n<>]/u',$s),'COVER_LINE_INVALID');return trim($s);}
 public static function shorten(string $s,int $max): string {$s=trim(preg_replace('/\[[0-9]+\]/u','',$s));if(mb_strlen($s)<=$max){return $s;}$s=mb_substr($s,0,$max-1);$cut=mb_strrpos($s,' ');if($cut!==false&&$cut>$max/2){$s=mb_substr($s,0,$cut);}return rtrim($s,' ,;:-').'…';}
 public static function facts(array $doc,array $snap): array {
  self::need(in_array($doc['schema']??'',['cyberdat-content-document/3','cyberdat-content-document/4'],true),'COVER_DOCUMENT');$f=$doc['key_facts'];$primary=$f['cve']??null;$sources=[];foreach($snap['sources']??[] as $s){$sources[$s['id']]=$s;}$chips=[];$basis=$snap['admission']['basis']??[];
  if(($f['status']??'')==='known_exploited'&&array_filter($sources,static fn($s)=>($s['role']??'')==='cisa_kev')){$chips[]=['kind'=>'kev','text'=>'ACTIVELY EXPLOITED','basis'=>'frozen CISA KEV'];}
  foreach($basis as $b){if(($b['reason']??'')==='ZERO_DAY'&&isset($sources[$b['source_id']])&&in_array($sources[$b['source_id']]['role'],['vendor_advisory','cert_advisory','cisa_kev','researcher'],true)&&($b['fragment_ids']??[])){$chips[]=['kind'=>'zero_day','text'=>'ZERO-DAY','basis'=>$b];break;}}
  if(is_array($f['fixed_in']??null)&&$f['fixed_in']){$literal=implode(' / ',$f['fixed_in']);$chips[]=['kind'=>'fix','text'=>'FIX: '.self::shorten($literal,33),'basis'=>$literal];}
  // Only an explicit CVSS score at a number-ledger location in an official frozen source. Ambiguity => omit.
  $scores=[];foreach($snap['fact_ledger']??[] as $fact){if(($fact['kind']??'')!=='number'){continue;}foreach($fact['locations']??[] as $loc){$s=$sources[$loc['source_id']]??null;if(!$s||!in_array($s['role'],['nvd','vendor_advisory','cert_advisory'],true)){continue;}$bits=explode('/',$loc['pointer']??'');$i=array_search('fragments',$bits,true);$fragment=$i!==false?($s['fragments'][(int)($bits[$i+1]??-1)]??null):null;$t=$fragment['text']??'';if(preg_match_all('/\bCVSS(?:\s+v?[234](?:\.[0-9])?)?(?:\s+(?:base\s+)?score)?\s*[:=]?\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)\b/i',$t,$m)){foreach($m[1] as $score){$literal=mb_substr($t,(int)$loc['start'],(int)$loc['end']-(int)$loc['start']);if(trim($literal)===$score){$scores[$score]=$loc;}}}}}
  if(count($scores)===1){$score=(string)array_key_first($scores);$chips[]=['kind'=>'cvss','text'=>'CVSS '.$score,'basis'=>$scores[$score]];}
  return ['product'=>(string)($f['product']??''),'primary_cve'=>$primary,'vendor'=>(string)($snap['scope']['target']['vendor']??''),'chips'=>$chips];
 }
}
