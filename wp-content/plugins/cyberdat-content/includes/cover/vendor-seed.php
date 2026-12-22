<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
/** Statistics only: no domain inference from a vendor's spelling or arbitrary NVD references. */
final class CDCA_Logo_Seed {
 public static function key(string $s): string {return preg_replace('/[^\p{L}\p{N}]+/u','',mb_strtolower(trim($s)));}
 public static function cpes(mixed $node,int $depth=0): array {
  if(!is_array($node)||$depth>12||($node['negate']??false)===true){return [];}$found=[];
  if(($node['vulnerable']??false)===true&&is_string($node['criteria']??null)&&preg_match('/^cpe:2\.3:[aho]:([a-z0-9_~.\-]+):/i',$node['criteria'],$m)){$found[]=$m[1];}
  foreach($node as $v){if(is_array($v)){foreach(self::cpes($v,$depth+1) as $name){$found[]=$name;}}}return array_values(array_unique($found));
 }
 public static function build(array $rows,array $registry,int $now,array $existing=[]): array {
  $vendors=[];$canonical=[];$aliasHits=[];foreach($existing as $v){foreach(array_merge([$v['display_name']],$v['aliases']??[]) as $label){$aliasHits[self::key($label)][$v['id']]=$v['display_name'];}}foreach($aliasHits as $key=>$hits){if(count($hits)===1){$canonical[$key]=array_values($hits)[0];}}$nvdRows=0;$withCpe=0;$cutoff=gmdate('Y-m-d H:i:s',strtotime('-3 years',$now));
  $add=static function(string $name,string $source,string $cve,array $proof)use(&$vendors,$canonical){$name=$canonical[self::key($name)]??$name;$key=self::key($name);if($key===''||mb_strlen($name)>100||preg_match('/[<>\p{C}]/u',$name)){return;}$vendors[$key]??=['display_name'=>$name,'aliases'=>[],'domains'=>[],'brand_url'=>'','press_url'=>'','counts'=>['kev'=>[],'nvd'=>[]],'proofs'=>[]];$vendors[$key]['counts'][$source][$cve]=true;if(count(array_filter($vendors[$key]['proofs'],static fn($p)=>$p['source']===($source==='kev'?'cisa_kev':'nvd_cpe')))<4){$vendors[$key]['proofs'][]=$proof;}};
  foreach($rows as $r){$k=$r['kev']??null;if(($r['source']??'')!=='kev'||!is_array($k)||!is_string($k['vendorProject']??null)||!is_string($k['cveID']??null)){continue;}$add($k['vendorProject'],'kev',$k['cveID'],['source'=>'cisa_kev','research_id'=>$r['id'],'cve'=>$k['cveID'],'locator'=>'/cisa_original/vendorProject','sha256'=>$r['sha256']]);}
  foreach($rows as $r){if(($r['source']??'')!=='nvd'||($r['published']??'')<$cutoff){continue;}++$nvdRows;$a=$r['applicability']??null;if(($a['status']??'')!=='usable'){continue;}$names=self::cpes($a['configurations']??[]);if($names){++$withCpe;}foreach($names as $raw){$key=self::key($raw);$name=str_replace('_',' ',$raw);$proof=['source'=>'nvd_cpe','research_id'=>$r['id'],'cve'=>$a['cve'],'locator'=>'/nvd_applicability/configurations','cpe_vendor'=>$raw,'sha256'=>$a['configurations_sha256']];$add(isset($vendors[$key])?$vendors[$key]['display_name']:$name,'nvd',$a['cve'],$proof);}}
  // Source Registry grants exact hosts only on an exact organization/name match.
  foreach($vendors as $key=>&$v){foreach($registry as $e){if(($e['role']??'')!=='vendor_advisory'||self::key($canonical[self::key($e['independence_group']??'')]??($e['independence_group']??''))!==$key){continue;}foreach($e['hosts']??[] as $host){try{CDCA_Logo_HTTP::host($host);$v['domains'][]=$host;}catch(Throwable $err){continue;}}$v['proofs'][]=['source'=>'source_registry','entry'=>$e['id'],'locator'=>'/entries/'.$e['id'].'/hosts'];}$v['domains']=array_slice(array_values(array_unique($v['domains'])),0,8);$v['frequency']=['kev'=>count($v['counts']['kev']),'nvd'=>count($v['counts']['nvd']),'unique_cves'=>count($v['counts']['kev']+$v['counts']['nvd'])];unset($v['counts']);}unset($v);
  uasort($vendors,static fn($a,$b)=>($b['frequency']['unique_cves']<=>$a['frequency']['unique_cves'])?:strcmp($a['display_name'],$b['display_name']));
  $kev=[];$nvd=[];foreach($vendors as $key=>$v){if($v['frequency']['kev']>0){$kev[$key]=$v;}else{$nvd[$key]=$v;}}$vendors=$kev+array_slice($nvd,0,100,true);uasort($vendors,static fn($a,$b)=>($b['frequency']['unique_cves']<=>$a['frequency']['unique_cves'])?:strcmp($a['display_name'],$b['display_name']));
  return ['vendors'=>array_values($vendors),'coverage'=>['since'=>$cutoff,'kev_unique_vendors'=>count($kev),'stored_nvd_rows_in_window'=>$nvdRows,'stored_nvd_with_usable_cpe'=>$withCpe,'nvd_global_ranking_complete'=>false,'nvd_supplement_limit'=>100,'generated_at'=>$now]];
 }
 public static function id(string $name): string {$slug=trim(preg_replace('/[^a-z0-9]+/','-',mb_strtolower($name)),'-');return (substr($slug,0,35)?:'vendor').'-'.substr(hash('sha256',mb_strtolower(trim($name))),0,8);}
}
