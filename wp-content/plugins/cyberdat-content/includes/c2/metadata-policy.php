<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
require_once __DIR__.'/identity-policy.php';
/** Registry metadata is not prose. Preserve scalar types and omit unkeyed/ambiguous optional fields. */
final class CDCA_C2_Metadata_Policy {
 public static function project(array $v):array {
  $p=CDCA_C2_Identity_Policy::policy()['metadata'];$m=$v['metadata']??[];$allowed=$v['allowed_cves']??[];$parts=[];$omissions=[];$omit=static function($field,$code)use(&$omissions){$omissions[]=['field'=>$field,'code'=>$code];};
  $empty=static fn()=>['policy'=>$p['revision'],'fragments'=>[],'omissions'=>[['field'=>'/cves','code'=>'SUBJECT_NOT_BOUND']]];
  if(!is_array($m)||!is_array($m['cves']??null)||!array_is_list($m['cves'])){return $empty();}$cves=$m['cves'];$selected=[];
  foreach($cves as $i=>$c){if(is_string($c)&&preg_match('/^CVE-[0-9]{4}-[0-9]{4,}$/D',$c)===1&&in_array($c,$allowed,true)&&!in_array($c,$selected,true)){$parts[]=['text'=>$c,'pointer'=>'/cves/'.$i,'kind'=>'cve'];$selected[]=$c;}}
  if(!$selected){return $empty();}$scoped=!array_diff($cves,$allowed)&&count(array_unique($cves,SORT_REGULAR))===1;
  if(!$scoped){$omit('/cwe','UNKEYED_METRIC');$omit('/cvss','UNKEYED_METRIC');}
  else{$cwes=$m['cwe']??[];$valid=is_array($cwes)&&array_is_list($cwes);if($valid){foreach($cwes as $c){if(!is_string($c)||preg_match('/^CWE-[0-9]+$/D',$c)!==1){$valid=false;break;}}}
   if($valid){$seen=[];foreach($cwes as $i=>$c){if(!isset($seen[$c])){$parts[]=['text'=>$c,'pointer'=>'/cwe/'.$i,'kind'=>'cwe'];$seen[$c]=true;}}}elseif($cwes!==null){$omit('/cwe','OPTIONAL_FIELD_INVALID');}
   if(($v['source_is_nvd']??null)===true){$assessments=[];$extra=$m['cvss_assessments']??[];if(is_array($extra)&&array_is_list($extra)){$assessments[]=['/cvss',$m['cvss']??null];foreach($extra as $i=>$a){$assessments[]=['/cvss_assessments/'.$i,$a];}}$scores=[];$bad=false;
    foreach($assessments as [$path,$a]){if($a===null){continue;}if($a instanceof stdClass){$a=get_object_vars($a);}elseif(!is_array($a)||array_is_list($a)){$bad=true;continue;}$score=$a['score']??null;
     if($score!==null){if((!is_int($score)&&!is_float($score))||!is_finite((float)$score)||$score<$p['score_min']||$score>$p['score_max']||abs($score*10-round($score*10))>=0.00000001){$bad=true;}else{$text=rtrim(rtrim(number_format((float)$score,1,'.',''),'0'),'.');$scores[$text]??=$path.'/score';}}
     foreach(['version','vector'] as $key){if(array_key_exists($key,$a)){$omit($path.'/'.$key,'CVSS_FORMAT_NOT_SOFTWARE_VERSION');}}
    }
    if($bad){$omit('/cvss','OPTIONAL_FIELD_INVALID');}elseif(count($scores)>1){$omit('/cvss','OPTIONAL_FIELD_AMBIGUOUS');}elseif($scores){$score=array_key_first($scores);$parts[]=['text'=>$p['cvss_label'].$score,'pointer'=>$scores[$score],'kind'=>'number'];}
   }elseif(($m['cvss']??null)!==null){$omit('/cvss','UNVERIFIED_METRIC_ROLE');}
  }
  return ['policy'=>$p['revision'],'fragments'=>$parts,'omissions'=>$omissions];
 }
}
