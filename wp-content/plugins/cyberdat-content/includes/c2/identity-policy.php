<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
/** Pure normative identity evaluator. Inputs are authenticated server projections, never worker claims. */
final class CDCA_C2_Identity_Policy {
 public static function native(mixed $v):mixed{if($v instanceof stdClass){$a=get_object_vars($v);if(!$a){return $v;}return array_map([self::class,'native'],$a);}if(is_array($v)){return array_map([self::class,'native'],$v);}return $v;}
 public static function data(string $name):array {
  if(!in_array($name,['policy','source-domains','alerts','retrieval-policy','cna-owners'],true)){throw new RuntimeException('IDENTITY_POLICY_UNAVAILABLE');}$root=dirname(__DIR__,2).'/resources/c2/identity/';$m=json_decode(file_get_contents($root.'manifest.json'),true,32,JSON_THROW_ON_ERROR);$entries=array_column($m['files'],'sha256','path');$file=$root.$name.'.json';if(!isset($entries[$name.'.json'])||is_link($file)||!hash_equals($entries[$name.'.json'],hash_file('sha256',$file))){throw new RuntimeException('IDENTITY_POLICY_UNAVAILABLE');}return json_decode(file_get_contents($file),true,64,JSON_THROW_ON_ERROR);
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
   foreach($matches as $i=>$m){if(!is_array($m)||!is_bool($m['vulnerable']??null)){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}if(!$m['vulnerable']){if(!is_string($m['criteria']??null)||!str_starts_with($m['criteria'],'cpe:2.3:')){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}continue;}[$v,$prod]=self::cpeParts($m['criteria']??null);$row=['vendor'=>$v,'product'=>$prod,'locator'=>$path.'/cpeMatch/'.$i.'/criteria','criteria'=>$m['criteria'],'conditions'=>$conditions];$bounds=array_intersect_key($m,array_fill_keys(['versionStartIncluding','versionStartExcluding','versionEndIncluding','versionEndExcluding'],true));if($bounds){$invalid=false;foreach($bounds as $value){if(!is_string($value)||$value===''||mb_strlen($value)>128){$invalid=true;}}if(isset($bounds['versionStartIncluding'],$bounds['versionStartExcluding'])||isset($bounds['versionEndIncluding'],$bounds['versionEndExcluding'])){$invalid=true;}if($invalid){$row['range_omitted']='OPTIONAL_FIELD_AMBIGUOUS';}else{$row['version_range']=$bounds;}}$out[]=$row;}
   foreach(['nodes','children'] as $name){$rows=array_key_exists($name,$x)?$x[$name]:[];if(!is_array($rows)||!array_is_list($rows)){throw new RuntimeException('SOURCE_APPLICABILITY_INVALID');}foreach($rows as $i=>$child){$visit($child,$path.'/'.$name.'/'.$i,$conditions,$depth+1);}}
  };
  foreach($configs as $i=>$x){$visit($x,'/configurations/'.$i,[],0);}return $out;
 }
 private static function result(string $code,array $candidates,array $proofs,array $aliases):array {
  usort($candidates,static fn($a,$b)=>strcmp($a['identity_sha256'],$b['identity_sha256']));usort($proofs,static fn($a,$b)=>[$a['record_id'],$a['locator'],$a['candidate_sha256']]<=>[$b['record_id'],$b['locator'],$b['candidate_sha256']]);usort($aliases,static fn($a,$b)=>[$a['candidate_sha256'],$a['vendor'],$a['value'],$a['proof']['record_id']]<=>[$b['candidate_sha256'],$b['vendor'],$b['value'],$b['proof']['record_id']]);
  return ['policy'=>self::policy()['revision'],'decision'=>$code==='IDENTITY_CONFIRMED'?'resolved':'card','code'=>$code,'target'=>$code==='IDENTITY_CONFIRMED'?$candidates[0]:null,'candidates'=>$candidates,'proofs'=>$proofs,'aliases'=>$aliases];
 }
 public static function displayProduct(string $value):string {
  if(preg_match('/^(.{3,}) \(([A-Z][A-Za-z0-9-]{1,9})\)$/uD',$value,$m)!==1){return $value;}preg_match_all('/[\p{L}\p{N}]+/u',$m[1],$words);$initials='';foreach($words[0] as $word){if(!in_array(mb_strtolower($word),['of','the','and'],true)){$initials.=mb_substr($word,0,1);}}return mb_strtolower($initials)===mb_strtolower(str_replace('-','',$m[2]))?$m[1]:$value;
 }
 /** Exact fields from the same authoritative KEV record; no synthesized publisher/product strings. */
 public static function kevFields(array $source,array $records):array {
  $cves=$source['cves']??[];if(($source['source']??null)!=='kev'||count($cves)!==1){return [];}
  foreach($records as $r){if(($r['authority']??null)==='cisa_kev'&&($r['verified']??null)===true&&($r['active']??null)===true&&($r['cve']??null)===$cves[0]&&($r['record_id']??null)===($source['research_item_id']??null)&&($r['sha256']??null)===($source['content_hash']??null)&&is_string($r['vendor']??null)&&is_string($r['original_product']??null)){
   return ['cveID'=>$r['cve'],'vendorProject'=>$r['vendor'],'product'=>$r['original_product']];
  }}return [];
 }
 /** [without the acronym, contracted]; the acronym must equal the initials of the words right in front of it. */
 public static function acronym(string $name):array {
  if(preg_match('/^(.+?) \(([A-Z][A-Za-z0-9-]{1,9})\)(.*)$/uD',$name,$m)!==1){return [$name,$name];}
  $words=explode(' ',$m[1]);$letters=str_replace('-','',$m[2]);$n=strlen($letters);if($n>count($words)){return [$name,$name];}
  $initials=implode('',array_map(static fn($w)=>mb_substr($w,0,1),array_slice($words,-$n)));if(mb_strtolower($initials)!==mb_strtolower($letters)){return [$name,$name];}
  return [$m[1].$m[3],implode(' ',array_merge(array_slice($words,0,-$n),[$m[2]])).$m[3]];
 }
 public static function familyMembers(string $original):array {return array_values(array_filter(preg_split('~'.self::policy()['family']['split_pattern'].'~u',trim($original)),static fn($p)=>trim($p)!==''));}
 /** Joint name of the contracted members, their common first and last words written once. */
 public static function familyName(array $members):string {
  $rows=array_map(static fn($m)=>explode(' ',self::acronym($m)[1]),$members);$head=[];$tail=[];$long=static fn($rows)=>!array_filter($rows,static fn($r)=>count($r)<=1);
  while($long($rows)&&count(array_unique(array_map(static fn($r)=>$r[0],$rows)))===1){$head[]=$rows[0][0];$rows=array_map(static fn($r)=>array_slice($r,1),$rows);}
  while($long($rows)&&count(array_unique(array_map(static fn($r)=>$r[count($r)-1],$rows)))===1){array_unshift($tail,$rows[0][count($rows[0])-1]);$rows=array_map(static fn($r)=>array_slice($r,0,-1),$rows);}
  $names=array_map(static fn($r)=>implode(' ',$r),$rows);$last=array_pop($names);$joint=$names?implode(', ',$names).' and '.$last:$last;return implode(' ',array_merge($head,[$joint],$tail));
 }
 public static function literal(string $text,string $name):bool {return $name!==''&&preg_match('~(?<![\p{L}\p{M}\p{N}_])'.preg_quote($name,'~').'(?![\p{L}\p{M}\p{N}_])~iu',$text)===1;}
 /** The text names the target: its literal name, or for a family the literal KEV product or every member in one of its own forms. */
 public static function namesProduct(string $text,string $product,?array $family=null):bool {
  if(self::literal($text,$product)){return true;}if($family===null){return false;}if(self::literal($text,$family['literal'])){return true;}
  foreach($family['members'] as $m){$found=false;foreach(array_unique([$m,...self::acronym($m)]) as $form){if(self::literal($text,$form)){$found=true;break;}}if(!$found){return false;}}return true;
 }
 /** Every literal form of the target a source may use (annotations and line scope). */
 public static function productForms(string $product,?array $family=null):array {
  $out=[$product];if($family!==null){$out[]=$family['literal'];foreach($family['members'] as $m){$out=array_merge($out,[$m],self::acronym($m));}}return array_values(array_unique($out));
 }
 private static function words(string $s):array {return preg_split('/[\s_-]+/u',mb_convert_case(Normalizer::normalize($s,Normalizer::FORM_C),MB_CASE_FOLD,'UTF-8'),-1,PREG_SPLIT_NO_EMPTY);}
 /** "DiskStation Manager (DSM)": one word of at least two capitals whose letters stand in the name in this order. */
 private static function withoutAbbreviation(string $s):string {
  $s=trim($s);if(preg_match('/^(.*\S)\s*\(([A-Z][A-Za-z0-9-]{1,9})\)$/uD',$s,$m)!==1||preg_match_all('/[A-Z]/',$m[2])<2){return $s;}
  $name=mb_strtolower($m[1]);$at=0;foreach(str_split(preg_replace('/[^a-z]/','',strtolower($m[2]))) as $c){$found=mb_strpos($name,$c,$at);if($found===false){return $s;}$at=$found+1;}return $m[1];
 }
 /** The one strict form two spellings of a product are compared in (policy same_name). Nothing similar, nothing approximate. */
 public static function plainName(string $product,array $vendors=[]):string {
  $last='/^(.*\S)[\s_-]+(?:'.implode('|',self::policy()['same_name']['last_words']).')$/iuD';$name=self::withoutAbbreviation($product);if(preg_match($last,$name,$m)===1){$name=self::withoutAbbreviation($m[1]);}$words=self::words($name);
  $fronts=array_values(array_filter(array_map([self::class,'words'],$vendors)));usort($fronts,static fn($a,$b)=>[count($b),$a]<=>[count($a),$b]);
  foreach($fronts as $front){if(count($words)>count($front)&&array_slice($words,0,count($front))===$front){$words=array_slice($words,count($front));break;}}return implode('',$words);
 }
 /** The CVE record lists this product in affected; its vendor may be spelled differently, the CVE number is the same. $affected: [vendor, product] pairs. */
 public static function recordNames(string $vendor,string $product,array $affected):bool {
  foreach($affected as [$v,$p]){if(self::plainName($product,[$vendor,$v])!==''&&self::plainName($product,[$vendor,$v])===self::plainName($p,[$vendor,$v])){return true;}}return false;
 }
 private static function jointName(array $v):bool {foreach($v['records']??[] as $r){if(($r['cve']??null)===$v['cve']&&($r['authority']??null)==='cisa_kev'&&is_string($r['original_product']??null)&&count(self::familyMembers($r['original_product']))>1){return true;}}return false;}
 /** One vendor, several product names. Provisional until the vendor bulletin of this CVE names every product; null: the old refusal stands. */
 private static function family(array $v,array $candidates,array $proofs):array|string|null {
  $p=self::policy()['family'];$kev=array_values(array_filter($v['records']??[],static fn($r)=>($r['cve']??null)===$v['cve']&&($r['authority']??null)==='cisa_kev'&&($r['verified']??null)===true&&($r['active']??null)===true&&is_string($r['original_product']??null)&&is_string($r['vendor']??null)));
  if(count(array_unique(array_map(static fn($r)=>self::norm($r['vendor'])."\0".self::norm($r['original_product']),$kev)))!==1){return null;}
  $r=$kev[0];$vendor=$r['vendor'];$original=implode(' ',preg_split('/\s+/u',trim($r['original_product'])));if(preg_match('~'.$p['placeholder_pattern'].'~iu',$original)){return null;}
  $same=[self::norm($vendor)];foreach($v['vendor_names']??[] as $names){$names=array_map([self::class,'norm'],$names);if(in_array(self::norm($vendor),$names,true)){$same=array_merge($same,$names);}}
  foreach($candidates as $c){if(!in_array(self::norm($c['vendor']),$same,true)){return null;}}
  $members=self::familyMembers($original);if(!$members||count($members)>$p['members_max']){return null;}
  $product=count($members)===1?self::displayProduct($original):$original;if(mb_strlen($product)>$p['name_max']&&count($members)>1){$product=self::familyName($members);}if(mb_strlen($product)>$p['name_max']){return 'PRODUCT_NAME_TOO_LONG';}
  $k=self::key($vendor,$product);$own=array_values(array_filter($proofs,static fn($x)=>$x['record_id']===$r['record_id']&&$x['authority']==='cisa_kev'));$proof=array_merge($own[0],['candidate_sha256'=>$k]);
  $out=self::result('IDENTITY_CONFIRMED',[['identity_sha256'=>$k,'vendor'=>$vendor,'product'=>$product]],[$proof],[['value'=>$original,'vendor'=>$vendor,'candidate_sha256'=>$k,'proof'=>$proof,'approval'=>'automatic_authoritative']]);
  $observed=self::result('MULTIPLE_PRODUCTS',array_values($candidates),$proofs,[]);
  $out['selection']=['policy'=>self::policy()['revision'],'selected_identity_sha256'=>$k,'excluded_identity_sha256'=>[],'reason'=>$p['reason'],'vendor_confirmation_required'=>true,'excluded_candidates'=>[],'excluded_proofs'=>[],'family'=>['literal'=>$original,'members'=>$members],'observed_candidates'=>$observed['candidates'],'observed_proofs'=>$observed['proofs']];return $out;
 }
 private static function ownCna(string $vendor):bool {foreach(self::data('cna-owners')['owners'] as $o){if(in_array(self::norm($vendor),array_map([self::class,'norm'],$o['vendor_names']),true)){return true;}}return false;}
 public static function resolve(array $v):array {
  $cve=$v['cve']??null;$candidates=[];$proofs=[];$aliases=[];$authorities=[];$error=null;$policy=self::policy();if(!is_string($cve)||preg_match('/^CVE-[0-9]{4}-[0-9]{4,}$/D',$cve)!==1){return self::result('IDENTITY_UNCERTAIN',[],[],[]);}
  foreach($v['records']??[] as $r){if(($r['cve']??null)!==$cve){continue;}if(!self::proof($r)){$error='IDENTITY_UNCERTAIN';continue;}if(!in_array($r['authority']??null,$policy['authorities'],true)||($r['verified']??null)!==true){continue;}if(($r['rejected']??null)===true){$error='SOURCE_REJECTED';continue;}if(($r['active']??null)!==true){continue;}$rows=[];
   if($r['authority']==='nvd_cpe'){if(($r['applicability_unusable']??null)===true){$error='SOURCE_APPLICABILITY_INVALID';continue;}if(($r['configurations']??null)===null){continue;}try{$rows=self::cpeRows($r['configurations']);}catch(RuntimeException $e){$error=$e->getMessage();continue;}}
   else{$vendor=$r['vendor']??null;$products=$r['products']??[];if(!is_string($vendor)||trim($vendor)===''||!is_array($products)||!array_is_list($products)){$error='IDENTITY_UNCERTAIN';continue;}foreach($products as $i=>$product){if(is_string($product)&&trim($product)!==''){$rows[]=['vendor'=>$vendor,'product'=>$product,'locator'=>$r['product_locators'][$i]??($r['locator'].'/products/'.$i)];}}}
   $keys=[];foreach($rows as $row){$vendor=$row['vendor'];$product=$row['product'];$mapped=array_values(array_filter($v['reviewed_equivalences']??[],static fn($a)=>self::norm($a['vendor'])===self::norm($vendor)&&self::norm($a['alias'])===self::norm($product)&&($a['approved']??null)===true));if(count($mapped)>1){$error='PRODUCT_IDENTITY_CONFLICT';continue;}if($mapped){$vendor=$mapped[0]['canonical_vendor'];$product=$mapped[0]['canonical_product'];}elseif($r['authority']==='cisa_kev'){$product=self::displayProduct($product);}$k=self::key($vendor,$product);$keys[]=$k;if(!isset($candidates[$k])){$candidates[$k]=['identity_sha256'=>$k,'vendor'=>$vendor,'product'=>$product];}$proof=['record_id'=>$r['record_id'],'sha256'=>$r['sha256'],'authority'=>$r['authority'],'locator'=>$r['authority']==='nvd_cpe'?$r['locator'].$row['locator']:$row['locator'],'candidate_sha256'=>$k];if($mapped&&isset($mapped[0]['provenance'])){$proof['equivalence']=$mapped[0]['provenance'];}if(isset($row['criteria'])){$proof['criteria']=$row['criteria'];$proof['conditions']=$row['conditions'];if(!empty($row['version_range'])){$proof['version_range']=$row['version_range'];}if(isset($row['range_omitted'])){$proof['range_omitted']=$row['range_omitted'];}}$proofs[]=$proof;$aliases[]=['value'=>$row['product'],'vendor'=>$row['vendor'],'candidate_sha256'=>$k,'proof'=>$proof,'approval'=>'automatic_authoritative'];if($r['authority']==='cisa_kev'&&self::displayProduct($row['product'])!==$row['product']){$aliases[]=['value'=>self::displayProduct($row['product']),'vendor'=>$row['vendor'],'candidate_sha256'=>$k,'proof'=>$proof,'approval'=>'automatic_authoritative'];}}
   if($keys){$authorities[$r['authority']]=array_values(array_unique(array_merge($authorities[$r['authority']]??[],$keys)));}
  }
  // "Multiple Products" is a placeholder of the catalog, not a product an article could name.
  foreach($v['records']??[] as $r){if($error===null&&($r['cve']??null)===$cve&&($r['authority']??null)==='cisa_kev'&&($r['active']??null)===true&&is_string($r['original_product']??null)&&preg_match('~'.$policy['family']['placeholder_pattern'].'~iu',trim($r['original_product']))){$error='MULTIPLE_PRODUCTS';}}
  $sets=array_values($authorities);$selection=null;$different=false;if(count($sets)>1){foreach(array_slice($sets,1) as $x){if(array_diff($x,$sets[0])||array_diff($sets[0],$x)){$different=true;}}}
  if($different){$common=$sets[0];foreach(array_slice($sets,1) as $x){$common=array_values(array_intersect($common,$x));}
   // A joint KEV name ("iOS and iPadOS") is never narrowed to the one product the CPE happens to spell alike.
   $joint=$error===null&&self::jointName($v)?self::family($v,$candidates,$proofs):null;if(is_array($joint)){return $joint;}
   // KEV and CPE name different products. The catalog's one product is kept for now when its vendor assigns its own CVE
   // numbers: the vendor's record decides, and it has to name that product (owner, 24.12.2026).
   $scoped=!$common&&$joint===null?($authorities['cisa_kev']??[]):[];$one=count($scoped)===1;$asked=$one&&self::ownCna($candidates[$scoped[0]]['vendor']);$reason=$asked?'VENDOR_RECORD_SCOPE':'CVE_TARGET_SCOPE';
   // Any other vendor: names of one vendor are a family as before; else the one product of the catalog waits for the CVE record (owner, 02.01.2027).
   if($one&&!$asked&&$error===null&&!self::jointName($v)){$joint=self::family($v,$candidates,$proofs);if(is_array($joint)){return $joint;}if($joint===null){$asked=true;$reason=$policy['same_name']['reason'];}}
   if((count($common)===1||$asked)&&$error===null&&$joint===null){$chosen=$asked?$scoped[0]:$common[0];$excluded=array_values(array_diff(array_keys($candidates),[$chosen]));sort($excluded,SORT_STRING);$selection=['policy'=>$policy['revision'],'selected_identity_sha256'=>$chosen,'excluded_identity_sha256'=>$excluded,'reason'=>$reason,'vendor_confirmation_required'=>true,'excluded_candidates'=>array_values(array_intersect_key($candidates,array_fill_keys($excluded,true))),'excluded_proofs'=>array_values(array_filter($proofs,static fn($p)=>$p['candidate_sha256']!==$chosen))];usort($selection['excluded_candidates'],static fn($a,$b)=>strcmp($a['identity_sha256'],$b['identity_sha256']));usort($selection['excluded_proofs'],static fn($a,$b)=>[$a['record_id'],$a['locator'],$a['candidate_sha256']]<=>[$b['record_id'],$b['locator'],$b['candidate_sha256']]);$candidates=[$chosen=>$candidates[$chosen]];$proofs=array_values(array_filter($proofs,static fn($p)=>$p['candidate_sha256']===$chosen));$aliases=array_values(array_filter($aliases,static fn($a)=>$a['candidate_sha256']===$chosen));}elseif($error===null){$joint??=self::family($v,$candidates,$proofs);if(is_array($joint)){return $joint;}$error=$joint??(count($common)>1?'MULTIPLE_PRODUCTS':'PRODUCT_IDENTITY_CONFLICT');}}
  $list=array_values($candidates);if($error!==null){return self::result($error,$list,$proofs,$aliases);}if(!$list){return self::result('IDENTITY_UNCERTAIN',[],$proofs,$aliases);}if(count($list)>1){$joint=self::family($v,$candidates,$proofs);if(is_array($joint)){return $joint;}if($joint!==null){return self::result($joint,$list,$proofs,$aliases);}return self::result('MULTIPLE_PRODUCTS',$list,$proofs,$aliases);}$out=self::result('IDENTITY_CONFIRMED',$list,$proofs,$aliases);if($selection!==null){$out['selection']=$selection;}return $out;
 }
 public static function group(array $v):array {
  $members=[];foreach($v['members']??[] as $m){$c=$m['cve'];if(isset($members[$c])&&$members[$c]['identity']!==$m['identity']){$cves=array_keys($members);sort($cves);return ['decision'=>'card','code'=>'PRODUCT_IDENTITY_CONFLICT','cves'=>$cves];}$members[$c]??=$m;}$cves=array_keys($members);sort($cves);if(!$cves){return ['decision'=>'card','code'=>'IDENTITY_UNCERTAIN','cves'=>[]];}if(count($cves)>self::policy()['max_group_cves']){return ['decision'=>'card','code'=>'GROUP_TOO_LARGE','cves'=>$cves];}$sets=[];$candidates=[];
  foreach($members as $m){$identity=$m['identity'];if($identity['code']!=='IDENTITY_CONFIRMED'){return ['decision'=>'card','code'=>$identity['code'],'cves'=>$cves];}$set=[];foreach($identity['candidates'] as $x){$set[]=$x['identity_sha256'];$candidates[$x['identity_sha256']]=$x;}$sets[]=$set;}$common=$sets[0];foreach(array_slice($sets,1) as $x){$common=array_values(array_intersect($common,$x));}if(count($common)!==1){return ['decision'=>'card','code'=>count($common)>1?'MULTIPLE_PRODUCTS':'PRODUCT_IDENTITY_CONFLICT','cves'=>$cves];}$key=$common[0];
  if(count($cves)>1||array_filter($members,static fn($m)=>($m['identity']['selection']['vendor_confirmation_required']??false)===true)){if(($v['bulletin_verified']??null)!==true){return ['decision'=>'card','code'=>'BULLETIN_SCOPE_UNVERIFIED','cves'=>$cves];}foreach($cves as $c){$pairs=array_filter($v['vendor_verified_pairs']??[],static fn($p)=>($p['cve']??null)===$c&&($p['product_sha256']??null)===$key&&($p['verified']??null)===true);if(!$pairs){return ['decision'=>'card','code'=>'BULLETIN_SCOPE_UNVERIFIED','cves'=>$cves];}}}
  $url=$v['bulletin_url']??'';if(count($cves)>1&&(!is_string($url)||preg_match('~^https://[^/?#@]+/[^?#]+$~D',$url)!==1)){return ['decision'=>'card','code'=>'BULLETIN_SCOPE_UNVERIFIED','cves'=>$cves];}
  return ['decision'=>count($cves)>1?'group':'single','code'=>count($cves)>1?'GROUP_CONFIRMED':'IDENTITY_CONFIRMED','cves'=>$cves,'target'=>$candidates[$key],'bulletin_group_sha256'=>hash('sha256',$url."\0".$key),'bulletin_url'=>$url,'representative_research_id'=>min(array_column($members,'research_id'))];
 }
}
