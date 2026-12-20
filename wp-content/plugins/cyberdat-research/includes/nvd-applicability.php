<?php
defined('ABSPATH')||exit;
/** Additive exact NVD applicability preservation; unavailable data never becomes a guessed CPE. */
function cdra_nvd_applicability($cve){
 if(!is_object($cve)||!property_exists($cve,'configurations')){return null;}
 $configs=$cve->configurations;$part=json_encode($configs,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES);$record=json_encode($cve,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES);
 $r=['schema'=>'cyberdat-nvd-applicability/1','cve'=>$cve->id,'nvd_last_modified'=>$cve->lastModified,'source_url'=>'https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds='.rawurlencode($cve->id),'record_sha256'=>hash('sha256',$record),'configurations_sha256'=>hash('sha256',$part),'status'=>'usable','reason'=>null,'configurations'=>$configs];
 if(strlen($part)>131072){$r['status']='unusable';$r['reason']='CPE_APPLICABILITY_TOO_LARGE';$r['configurations']=null;return $r;}
 $count=0;$walk=function($node,$depth)use(&$walk,&$count){if(!is_object($node)||++$count>256||$depth>12){return false;}if(isset($node->operator)&&!in_array($node->operator,['AND','OR'],true)){return false;}if(property_exists($node,'negate')&&!is_bool($node->negate)){return false;}
  if(property_exists($node,'cpeMatch')){if(!is_array($node->cpeMatch)){return false;}foreach($node->cpeMatch as $m){if(!is_object($m)||!is_bool($m->vulnerable??null)||!is_string($m->criteria??null)||!str_starts_with($m->criteria,'cpe:2.3:')||strlen($m->criteria)>2048){return false;}}}
  foreach(['nodes','children'] as $name){if(property_exists($node,$name)){if(!is_array($node->$name)){return false;}foreach($node->$name as $child){if(!$walk($child,$depth+1)){return false;}}}}return true;};
 if(!is_array($configs)){$r['status']='unusable';$r['reason']='CPE_APPLICABILITY_SHAPE';}
 elseif(!$configs){$r['status']='unavailable';$r['reason']='CPE_NOT_SUPPLIED';}
 else{foreach($configs as $node){if(!$walk($node,0)){$r['status']='unusable';$r['reason']='CPE_APPLICABILITY_SHAPE_OR_LIMIT';break;}}}
 return $r;
}
