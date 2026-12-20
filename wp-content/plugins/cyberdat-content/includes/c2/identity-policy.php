<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
/** Pure normative identity evaluator. Inputs are authenticated server projections, never worker claims. */
final class CDCA_C2_Identity_Policy {
 public static function native(mixed $v):mixed{if($v instanceof stdClass){$a=get_object_vars($v);if(!$a){return $v;}return array_map([self::class,'native'],$a);}if(is_array($v)){return array_map([self::class,'native'],$v);}return $v;}
 public static function data(string $name):array {
  if(!in_array($name,['policy','source-domains','alerts'],true)){throw new RuntimeException('IDENTITY_POLICY_UNAVAILABLE');}$root=dirname(__DIR__,2).'/resources/c2/identity/';$m=json_decode(file_get_contents($root.'manifest.json'),true,32,JSON_THROW_ON_ERROR);$entries=array_column($m['files'],'sha256','path');$file=$root.$name.'.json';if(!isset($entries[$name.'.json'])||is_link($file)||!hash_equals($entries[$name.'.json'],hash_file('sha256',$file))){throw new RuntimeException('IDENTITY_POLICY_UNAVAILABLE');}return json_decode(file_get_contents($file),true,64,JSON_THROW_ON_ERROR);
 }
 public static function policy():array{return self::data('policy');}
 public static function norm(string $s):string{return implode(' ',preg_split('/\s+/u',trim(str_replace('_',' ',mb_convert_case(Normalizer::normalize($s,Normalizer::FORM_C),MB_CASE_FOLD,'UTF-8'))),-1,PREG_SPLIT_NO_EMPTY));}
 public static function key(string $v,string $p):string{return hash('sha256',self::norm($v)."\0".self::norm($p));}
 private static function proof(array $r):bool{return is_int($r['record_id']??null)&&$r['record_id']>0&&is_string($r['sha256']??null)&&preg_match('/^[a-f0-9]{64}$/D',$r['sha256'])===1&&is_string($r['locator']??null)&&str_starts_with($r['locator'],'/');}
 public static function cpeParts(mixed $s):array {
  if(!is_string($s)||strlen($s)>2048){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}$parts=[];$current='';$escaped=false;
  foreach(mb_str_split($s) as $ch){if($escaped){$current.='\\'.$ch;$escaped=false;}elseif($ch==='\\'){$escaped=true;}elseif($ch===':'){$parts[]=$current;$current='';}else{$current.=$ch;}}
  if($escaped){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}$parts[]=$current;
  if(count($parts)!==13||array_slice($parts,0,2)!==['cpe','2.3']||!in_array($parts[2],['a','o','h'],true)||in_array($parts[3],['','*','-'],true)||in_array($parts[4],['','*','-'],true)){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}
  return [preg_replace('/\\\\(.)/us','$1',$parts[3]),preg_replace('/\\\\(.)/us','$1',$parts[4])];
 }
 public static function cpeRows(mixed $configs):array {
  $out=[];$count=0;$p=self::policy();if(!is_array($configs)||!array_is_list($configs)){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}
  $visit=function($x,$path,$conditions,$depth)use(&$visit,&$out,&$count,$p){++$count;if($count>$p['max_cpe_nodes']||$depth>$p['max_cpe_depth']||!is_array($x)||array_is_list($x)){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}
   $op=array_key_exists('operator',$x)?$x['operator']:'OR';$neg=array_key_exists('negate',$x)?$x['negate']:false;if(!in_array($op,['AND','OR'],true)||!is_bool($neg)||$neg){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}$conditions[]=['path'=>$path,'operator'=>$op];
   $matches=array_key_exists('cpeMatch',$x)?$x['cpeMatch']:[];if(!is_array($matches)||!array_is_list($matches)){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}
   foreach($matches as $i=>$m){if(!is_array($m)||!is_bool($m['vulnerable']??null)){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}if(!$m['vulnerable']){if(!is_string($m['criteria']??null)||!str_starts_with($m['criteria'],'cpe:2.3:')){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}continue;}[$v,$prod]=self::cpeParts($m['criteria']??null);$out[]=['vendor'=>$v,'product'=>$prod,'locator'=>$path.'/cpeMatch/'.$i.'/criteria','criteria'=>$m['criteria'],'conditions'=>$conditions];}
   foreach(['nodes','children'] as $name){$rows=array_key_exists($name,$x)?$x[$name]:[];if(!is_array($rows)||!array_is_list($rows)){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}foreach($rows as $i=>$child){$visit($child,$path.'/'.$name.'/'.$i,$conditions,$depth+1);}}
  };
  foreach($configs as $i=>$x){$visit($x,'/configurations/'.$i,[],0);}return $out;
 }
 private static function result(string $code,array $candidates,array $proofs,array $aliases):array {
  usort($candidates,static fn($a,$b)=>strcmp($a['identity_sha256'],$b['identity_sha256']));usort($proofs,static fn($a,$b)=>[$a['record_id'],$a['locator'],$a['candidate_sha256']]<=>[$b['record_id'],$b['locator'],$b['candidate_sha256']]);usort($aliases,static fn($a,$b)=>[$a['candidate_sha256'],$a['vendor'],$a['value'],$a['proof']['record_id']]<=>[$b['candidate_sha256'],$b['vendor'],$b['value'],$b['proof']['record_id']]);
  return ['policy'=>self::policy()['revision'],'decision'=>$code==='IDENTITY_CONFIRMED'?'resolved':'card','code'=>$code,'target'=>$code==='IDENTITY_CONFIRMED'?$candidates[0]:null,'candidates'=>$candidates,'proofs'=>$proofs,'aliases'=>$aliases];
 }
 public static function resolve(array $v):array {
  $cve=$v['cve']??null;$candidates=[];$proofs=[];$aliases=[];$authorities=[];$error=null;$policy=self::policy();if(!is_string($cve)||preg_match('/^CVE-[0-9]{4}-[0-9]{4,}$/D',$cve)!==1){return self::result('IDENTITY_UNCERTAIN',[],[],[]);}
  foreach($v['records']??[] as $r){if(($r['cve']??null)!==$cve){continue;}if(!self::proof($r)){$error='IDENTITY_UNCERTAIN';continue;}if(!in_array($r['authority']??null,$policy['authorities'],true)||($r['verified']??null)!==true){continue;}if(($r['rejected']??null)===true){$error='SOURCE_REJECTED';continue;}if(($r['active']??null)!==true){continue;}$rows=[];
   if($r['authority']==='nvd_cpe'){if(($r['applicability_unusable']??null)===true){$error='SOURCE_APPLICABILITY_INVALID';continue;}if(($r['configurations']??null)===null){continue;}try{$rows=self::cpeRows($r['configurations']);}catch(RuntimeException $e){$error=$e->getMessage();continue;}}
   else{$vendor=$r['vendor']??null;$products=$r['products']??[];if(!is_string($vendor)||trim($vendor)===''||!is_array($products)||!array_is_list($products)){$error='IDENTITY_UNCERTAIN';continue;}foreach($products as $i=>$product){if(is_string($product)&&trim($product)!==''){$rows[]=['vendor'=>$vendor,'product'=>$product,'locator'=>$r['product_locators'][$i]??($r['locator'].'/products/'.$i)];}}}
   $keys=[];foreach($rows as $row){$vendor=$row['vendor'];$product=$row['product'];$mapped=array_values(array_filter($v['reviewed_equivalences']??[],static fn($a)=>self::norm($a['vendor'])===self::norm($vendor)&&self::norm($a['alias'])===self::norm($product)&&($a['approved']??null)===true));if(count($mapped)>1){$error='PRODUCT_IDENTITY_CONFLICT';continue;}if($mapped){$vendor=$mapped[0]['canonical_vendor'];$product=$mapped[0]['canonical_product'];}$k=self::key($vendor,$product);$keys[]=$k;if(!isset($candidates[$k])){$candidates[$k]=['identity_sha256'=>$k,'vendor'=>$vendor,'product'=>$product];}$proof=['record_id'=>$r['record_id'],'sha256'=>$r['sha256'],'authority'=>$r['authority'],'locator'=>$r['authority']==='nvd_cpe'?$r['locator'].$row['locator']:$row['locator'],'candidate_sha256'=>$k];if($mapped&&isset($mapped[0]['provenance'])){$proof['equivalence']=$mapped[0]['provenance'];}if(isset($row['criteria'])){$proof['criteria']=$row['criteria'];$proof['conditions']=$row['conditions'];}$proofs[]=$proof;if(true){$aliases[]=['value'=>$row['product'],'vendor'=>$row['vendor'],'candidate_sha256'=>$k,'proof'=>$proof,'approval'=>'automatic_authoritative'];}}
   if($keys){$authorities[$r['authority']]=array_values(array_unique(array_merge($authorities[$r['authority']]??[],$keys)));}
  }
  $sets=array_values($authorities);if(count($sets)>1){foreach(array_slice($sets,1) as $x){if(array_diff($x,$sets[0])||array_diff($sets[0],$x)){$error??='PRODUCT_IDENTITY_CONFLICT';}}}
  $list=array_values($candidates);if($error!==null){return self::result($error,$list,$proofs,$aliases);}if(!$list){return self::result('IDENTITY_UNCERTAIN',[],$proofs,$aliases);}if(count($list)>1){return self::result('MULTIPLE_PRODUCTS',$list,$proofs,$aliases);}return self::result('IDENTITY_CONFIRMED',$list,$proofs,$aliases);
 }
 public static function group(array $v):array {
  $members=[];foreach($v['members']??[] as $m){$c=$m['cve'];if(isset($members[$c])&&$members[$c]['identity']!==$m['identity']){$cves=array_keys($members);sort($cves);return ['decision'=>'card','code'=>'PRODUCT_IDENTITY_CONFLICT','cves'=>$cves];}$members[$c]??=$m;}$cves=array_keys($members);sort($cves);if(!$cves){return ['decision'=>'card','code'=>'IDENTITY_UNCERTAIN','cves'=>[]];}if(count($cves)>self::policy()['max_group_cves']){return ['decision'=>'card','code'=>'GROUP_TOO_LARGE','cves'=>$cves];}$sets=[];$candidates=[];
  foreach($members as $m){$identity=$m['identity'];if($identity['code']!=='IDENTITY_CONFIRMED'){return ['decision'=>'card','code'=>$identity['code'],'cves'=>$cves];}$set=[];foreach($identity['candidates'] as $x){$set[]=$x['identity_sha256'];$candidates[$x['identity_sha256']]=$x;}$sets[]=$set;}$common=$sets[0];foreach(array_slice($sets,1) as $x){$common=array_values(array_intersect($common,$x));}if(count($common)!==1){return ['decision'=>'card','code'=>count($common)>1?'MULTIPLE_PRODUCTS':'PRODUCT_IDENTITY_CONFLICT','cves'=>$cves];}$key=$common[0];
  if(count($cves)>1){if(($v['bulletin_verified']??null)!==true){return ['decision'=>'card','code'=>'BULLETIN_SCOPE_UNVERIFIED','cves'=>$cves];}foreach($cves as $c){$pairs=array_filter($v['vendor_verified_pairs']??[],static fn($p)=>($p['cve']??null)===$c&&($p['product_sha256']??null)===$key&&($p['verified']??null)===true);if(!$pairs){return ['decision'=>'card','code'=>'BULLETIN_SCOPE_UNVERIFIED','cves'=>$cves];}}}
  $url=$v['bulletin_url']??'';if(count($cves)>1&&(!is_string($url)||preg_match('~^https://[^/?#@]+/[^?#]+$~D',$url)!==1)){return ['decision'=>'card','code'=>'BULLETIN_SCOPE_UNVERIFIED','cves'=>$cves];}
  return ['decision'=>count($cves)>1?'group':'single','code'=>count($cves)>1?'GROUP_CONFIRMED':'IDENTITY_CONFIRMED','cves'=>$cves,'target'=>$candidates[$key],'bulletin_group_sha256'=>hash('sha256',$url."\0".$key),'bulletin_url'=>$url,'representative_research_id'=>min(array_column($members,'research_id'))];
 }
}
