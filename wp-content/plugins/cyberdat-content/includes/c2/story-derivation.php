<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Source-dependent projection only. Does not modify old snapshots, ingestion or the worker. */
final class CDCA_C2_Story_Derivation {
 public static function product(string $vendor,string $product): string {
  foreach(CDCA_C2_Story::data('derivation-policy')['product_aliases'] as $a){if(strcasecmp($a['vendor'],$vendor)===0&&strcasecmp($a['input'],$product)===0){return $a['canonical'];}}return $product;
 }
 public static function types(array $explicit,array $cwes,string $impact): array {
  if($explicit){return array_values(array_unique($explicit));}$p=CDCA_C2_Story::data('derivation-policy');$out=[];
  foreach($cwes as $cwe){if(isset($p['cwe_map'][$cwe])){$out[]=$p['cwe_map'][$cwe];}}
  foreach($p['conditional_cwe_map'] as $r){if(in_array($r['cwe'],$cwes,true)&&preg_match('~'.$r['impact_pattern'].'~iu',$impact)){$out[]=$r['type'];}}
  foreach($p['impact_patterns'] as $type=>$pattern){if(preg_match('~'.$pattern.'~iu',$impact)){$out[]=$type;}}
  return array_values(array_unique($out?:($cwes||trim($impact)!==''?['unclassified']:[])));
 }
 public static function entities(array $names): array {$stop=array_map([CDCA_C2_Story::class,'norm'],CDCA_C2_Story::data('derivation-policy')['non_entity_words']);return array_values(array_unique(array_filter($names,static fn($n)=>!in_array(CDCA_C2_Story::norm($n),$stop,true))));}
 public static function vector(string $vector): ?string {
  if(!preg_match('~^CVSS:3\.[01]/~D',$vector)){return null;}$parts=explode('/',$vector);array_shift($parts);$m=[];$allowed=['AV'=>'NALP','AC'=>'LH','PR'=>'NLH','UI'=>'NR','S'=>'UC','C'=>'HLN','I'=>'HLN','A'=>'HLN','E'=>'XHFPU','RL'=>'XUWTO','RC'=>'XCRU','CR'=>'XHML','IR'=>'XHML','AR'=>'XHML','MAV'=>'XNALP','MAC'=>'XLH','MPR'=>'XNLH','MUI'=>'XNR','MS'=>'XUC','MC'=>'XNLH','MI'=>'XNLH','MA'=>'XNLH'];
  foreach($parts as $part){$kv=explode(':',$part);if(count($kv)!==2||isset($m[$kv[0]])||!isset($allowed[$kv[0]])||strlen($kv[1])!==1||!str_contains($allowed[$kv[0]],$kv[1])){return null;}$m[$kv[0]]=$kv[1];}foreach(['AV','AC','PR','UI','S','C','I','A'] as $key){if(!isset($m[$key])){return null;}}
  $weights=['H'=>0.56,'L'=>0.22,'N'=>0.0];$iss=1-(1-$weights[$m['C']])*(1-$weights[$m['I']])*(1-$weights[$m['A']]);$impact=$m['S']==='U'?6.42*$iss:7.52*($iss-0.029)-3.25*pow($iss-0.02,15);if($impact<=0){return '0';}
  $av=['N'=>0.85,'A'=>0.62,'L'=>0.55,'P'=>0.2];$ac=['L'=>0.77,'H'=>0.44];$pr=$m['S']==='U'?['N'=>0.85,'L'=>0.62,'H'=>0.27]:['N'=>0.85,'L'=>0.68,'H'=>0.5];$ui=['N'=>0.85,'R'=>0.62];$v=min(($m['S']==='C'?1.08:1)*($impact+8.22*$av[$m['AV']]*$ac[$m['AC']]*$pr[$m['PR']]*$ui[$m['UI']]),10);$i=(int)floor($v*100000+0.5);$score=$i%10000===0?$i/100000:(floor($i/10000)+1)/10;return rtrim(rtrim(number_format($score,1,'.',''),'0'),'.');
 }
 public static function scores(string $text): array {
  $out=[];$json=json_decode($text,true);if(is_array($json)){foreach(['cvss','baseScore'] as $key){$v=$json[$key]??null;if((is_int($v)||is_float($v))&&$v>=0&&$v<=10&&abs($v*10-round($v*10))<0.00000001){$out[]=(string)$v;}}}preg_match_all('~\bCVSS\b\s*(?:base\s*)?(?:score\s*)?[:=]?\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)(?![0-9./])~i',$text,$m);foreach($m[1] as $v){$out[]=(string)(float)$v;}
  preg_match_all('~CVSS:3\.[01]/[A-Z0-9:/]+~',$text,$v);foreach($v[0] as $vector){$score=self::vector($vector);if($score!==null){$out[]=$score;}}return array_values(array_unique($out));
 }
 public static function mechanism(string $role,bool $truncated,string $text): bool {$p=CDCA_C2_Story::data('derivation-policy');if($truncated||!in_array($role,$p['mechanism_roles'],true)){return false;}foreach(preg_split('/[.!?]\s+/u',$text) as $sentence){if(preg_match('~'.$p['mechanism_pattern'].'~isu',$sentence)&&!preg_match('~'.$p['mechanism_exclusions'].'~iu',$sentence)){return true;}}return false;}

 public static function directive(stdClass $src,stdClass $fragment): bool {
  $ok=$src->content_truncated===false&&$src->role==='vendor_advisory';
  return $ok&&(bool)preg_match('~'.CDCA_C2_Story::data('derivation-policy')['directive_pattern'].'~iu',$fragment->text);
 }
 public static function omissions(stdClass $s,array $facts,bool $undisclosed=false): array {
  $p=CDCA_C2_Story::data('derivation-policy');$sources=array_values(array_filter($s->sources,static fn($src)=>$src->role!=='cyberdat_context'&&$src->content_truncated===false));$ids=array_map(static fn($src)=>$src->id,$sources);$hash=CDCA_C2_JSON::hash($sources);$out=[];
  $v2=property_exists($s,'derivation_policy');foreach($s->article_support->omissions as $u){foreach($p['omission_topics'] as $key=>$pattern){if(preg_match('~'.$pattern.'~iu',$u->topic)&&empty($facts[$key])){$out[]=['id'=>$u->id,'fact_key'=>$key,'topic'=>$u->topic,'sources_reviewed'=>$ids,'sources_sha256'=>$hash];break;}}}foreach(['affected_count'=>'number of affected deployments','actor'=>'attacker identity','attack_vector'=>'attack vector','fixed_versions'=>'fixed versions','cvss'=>'CVSS score'] as $key=>$topic){if(empty($facts[$key])&&!array_filter($out,static fn($u)=>$u['fact_key']===$key)&&$ids&&!($v2&&$key==='fixed_versions')){$out[]=['id'=>'OM'.(count($out)+1),'fact_key'=>$key,'topic'=>$topic,'sources_reviewed'=>$ids,'sources_sha256'=>$hash];}}
  if($v2){$rule=CDCA_C2_Story_Rules::data();if($ids&&$undisclosed){$out[]=['id'=>'OM'.(count($out)+1),'fact_key'=>'attack_details','topic'=>$rule['attack_details']['topic'],'sources_reviewed'=>$ids,'sources_sha256'=>$hash];}$order=array_flip($rule['omission_order']);usort($out,static fn($a,$b)=>$order[$a['fact_key']]<=>$order[$b['fact_key']]);}return $out;
 }
}
