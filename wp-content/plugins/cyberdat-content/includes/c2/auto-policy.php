<?php
declare(strict_types=1);
defined('ABSPATH') || exit;require_once __DIR__.'/identity-policy.php';
class CDCA_C2_Auto_Error extends RuntimeException {
 public static function need(bool $ok,string $code): void {if(!$ok){throw new self($code);}}
}
final class CDCA_C2_Auto_Busy extends RuntimeException {}
final class CDCA_C2_Auto_Card extends CDCA_C2_Auto_Error {
 public function __construct(public readonly array $assessment){parent::__construct('ARTICLE_EVIDENCE_INSUFFICIENT');}
}
/** Normative automatic-admission evaluator; no HTTP, WordPress writes or worker input. */
final class CDCA_C2_Auto_Policy {
 public static function data(): array {$root=dirname(__DIR__,2).'/resources/c2/auto-import/';$m=json_decode(file_get_contents($root.'manifest.json'),true,32,JSON_THROW_ON_ERROR);foreach($m['files'] as $f){self::integrity(is_file($root.$f['path'])&&!is_link($root.$f['path'])&&hash_equals($f['sha256'],hash_file('sha256',$root.$f['path'])));}return json_decode(file_get_contents($root.'policy.json'),true,32,JSON_THROW_ON_ERROR);}
 private static function integrity(bool $ok): void {if(!$ok){throw new CDCA_C2_Auto_Error('CAPACITY_UNAVAILABLE');}}
 public static function reportId(string $text): string {return 'body:'.hash('sha256',trim(preg_replace('/\\s+/u',' ',mb_convert_case(Normalizer::normalize($text,Normalizer::FORM_C),MB_CASE_FOLD,'UTF-8'))));}
 public static function originalStatement(string $text): bool {
  $p=self::data();if(preg_match('~'.$p['derivative_pattern'].'~u',$text)){return false;}
  foreach(preg_split('/[.!?]\\s+/u',$text) as $sentence){if(preg_match('~'.$p['original_reporting_pattern'].'~u',$sentence)&&!preg_match('~'.$p['uncertain_signal_pattern'].'~u',$sentence)){return true;}}return false;
 }
 public static function explicitScores(array $source): array {
  $out=[];foreach(array_merge([$source['cvss']??null],$source['cvss_assessments']??[]) as $assessment){$v=is_array($assessment)?($assessment['score']??null):null;if((is_int($v)||is_float($v))&&is_finite((float)$v)&&$v>=0&&$v<=10&&abs($v*10-round($v*10))<0.00000001){$out[]=rtrim(rtrim(number_format((float)$v,1,'.',''),'0'),'.');}}return array_values(array_unique($out));
 }
 public static function blueprint(array $sources,bool $popular=false,array $scores=[],bool $importance=false): ?string {
  $p=self::data();$good=array_values(array_filter($sources,static fn($s)=>($s['proof_verified']??null)===true&&($s['scope_certain']??null)===true&&($s['content_truncated']??null)===false));
  foreach($good as $s){if(($s['proof']??null)==='official_kev'&&($s['role']??null)==='cisa_kev'){return 'CISA_KEV';}}
  foreach($p['blueprint_patterns'] as $code=>$pattern){foreach($good as $s){if(!in_array($s['role']??null,$p['org_roles'],true)){continue;}foreach(preg_split('/[.!?]\\s+/u',$s['text']??'') as $sentence){if(preg_match('~'.$pattern.'~u',$sentence)&&!preg_match('~'.$p['uncertain_signal_pattern'].'~u',$sentence)){return $code;}}}}
  if($popular&&count(array_unique($scores,SORT_REGULAR))===1&&(float)$scores[0]>=9&&(float)$scores[0]<=10){return 'CRITICAL_POPULAR_PRODUCT';}
  return $importance?'IMPORTANT_RESEARCH':null;
 }
 public static function assess(array $v): array {
  $p=self::data();$reasons=[];$sources=[];$groups=[];$reports=[];
  if(($v['identity_certain']??null)!==true){$reasons[]='IDENTITY_UNCERTAIN';}
  if(!in_array($v['blueprint_reason']??null,$p['reasons'],true)){$reasons[]='NO_BLUEPRINT_REASON';}
  if(($v['blueprint_reason']??null)==='IMPORTANT_RESEARCH'&&($v['importance_approved']??null)!==true){$reasons[]='IMPORTANCE_REQUIRES_EDITOR';}
  foreach($v['sources'] as $s){$why=[];
   if(!in_array($s['proof']??null,$p['proofs'],true)||($s['proof_verified']??null)!==true){$why[]='ORIGIN_UNCERTAIN';}
   if(!in_array($s['role']??null,$p['org_roles'],true)){$why[]='ROLE_NOT_INDEPENDENT';}
   if(!is_string($s['organization']??null)||$s['organization']===''||!is_string($s['report_id']??null)||$s['report_id']===''){$why[]='ORIGIN_UNCERTAIN';}
   if(($s['content_truncated']??null)!==false){$why[]='COMPLETENESS_UNCERTAIN';}
   if(($s['scope_certain']??null)!==true){$why[]='SCOPE_UNCERTAIN';}
   if(!empty($s['derived_from'])||preg_match('~'.$p['derivative_pattern'].'~u',$s['text']??'')){$why[]='DERIVED_REPORT';}
   if(!$why&&in_array($s['organization'],$groups,true)){$why[]='SAME_ORGANIZATION';}
   if(!$why&&in_array($s['report_id'],$reports,true)){$why[]='SAME_REPORT';}
   if(!$why){$groups[]=$s['organization'];$reports[]=$s['report_id'];}
   $sources[]=['source_id'=>$s['source_id'],'organization'=>$s['organization']??null,'report_id'=>$s['report_id']??null,'counted'=>!$why,'reasons'=>array_values(array_unique($why))];
  }
  if(count($groups)<2){$reasons[]='INSUFFICIENT_INDEPENDENT_ORGANIZATIONS';}
  foreach(['happened'=>'NO_WHAT_HAPPENED','mechanism'=>'NO_ATTACK_MECHANISM','action'=>'NO_WHAT_TO_DO'] as $key=>$code){if(($v[$key]??null)!==true){$reasons[]=$code;}}
  return ['policy'=>$p['policy'],'assessment_mode'=>'automatic','decision'=>$reasons?'card':'article','blueprint_reason'=>$v['blueprint_reason']??null,'reasons'=>$reasons,'independent_groups'=>$groups,'sources'=>$sources];
 }
 public static function day(int $now,int $offset=0): array {
  $d=(new DateTimeImmutable('@'.$now))->setTimezone(new DateTimeZone(self::data()['timezone']))->setTime(0,0);
  if($offset){$d=$d->modify(($offset>0?'+':'').$offset.' days');}
  return ['date'=>$d->format('Y-m-d'),'start'=>$d->getTimestamp(),'end'=>$d->modify('+1 day')->getTimestamp()];
 }
 public static function product(string $vendor,string $product): string {
  $value=Normalizer::normalize(CDCA_C2_Identity_Policy::displayProduct($product),Normalizer::FORM_C);$value=mb_convert_case(trim($value),MB_CASE_FOLD,'UTF-8');
  $vp=Normalizer::normalize($vendor,Normalizer::FORM_C);$vp=mb_convert_case(trim($vp),MB_CASE_FOLD,'UTF-8');
  $aliases=CDCA_C2_Story::data('derivation-policy')['product_aliases'];foreach($aliases as $a){if(mb_strtolower($a['vendor'])===$vp&&mb_strtolower($a['input'])===$value){$value=mb_strtolower($a['canonical']);}}
  return $value;
 }
 public static function key(array $target,string $subject=''): string {
  CDCA_C2_Auto_Error::need(is_string($target['product']??null)&&trim($target['product'])!==''&&is_string($target['vendor']??null),'IDENTITY_UNCERTAIN');
  $cve=$target['cve']??null;CDCA_C2_Auto_Error::need(($cve===null?($subject!==''&&strlen($subject)<=160):(is_string($cve)&&preg_match('/^CVE-[0-9]{4}-[0-9]{4,}$/D',$cve))),'IDENTITY_UNCERTAIN');
  return hash('sha256',($cve??$subject)."\0".self::product($target['vendor'],$target['product']));
 }
}
