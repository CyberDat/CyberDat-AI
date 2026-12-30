<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Private content-addressed PNGs; owner entries use nonce handlers; trusted frozen inputs may add pending vendors only. */
final class CDCA_Logo_Library {
 public const OPTION='cdca_cover_vendors_v1';
 public function __construct(public readonly string $root){$test=defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli';CDCA_Cover_Policy::need(($test||$root==='/var/lib/cyberdat-staging/content-c2/branding')&&is_dir($root)&&!is_link($root)&&realpath($root)===$root&&(fileperms($root)&0077)===0,'BRANDING_STORAGE_UNAVAILABLE');}
 public static function validate(array $v): array {
  CDCA_Cover_Policy::need(preg_match('/^[a-z0-9][a-z0-9-]{0,47}$/D',$v['id']??'')&&is_string($v['display_name']??null)&&mb_strlen($v['display_name'])<=100&&trim($v['display_name'])!==''&&!preg_match('/[<>\p{C}]/u',$v['display_name']),'VENDOR_INVALID');$domains=array_values(array_unique($v['domains']??[]));CDCA_Cover_Policy::need(count($domains)>=1&&count($domains)<=8,'VENDOR_DOMAINS');foreach($domains as $h){CDCA_Logo_HTTP::host($h);}foreach(['brand_url','press_url'] as $k){if(!empty($v[$k])){CDCA_Logo_HTTP::url($v[$k],$domains);}}$aliases=array_values(array_unique(array_filter($v['aliases']??[],'is_string')));CDCA_Cover_Policy::need(count($aliases)<=16,'VENDOR_ALIASES');foreach($aliases as $a){CDCA_Cover_Policy::need(mb_strlen($a)<=100&&!preg_match('/[<>\p{C}]/u',$a),'VENDOR_ALIASES');}return ['id'=>$v['id'],'display_name'=>trim($v['display_name']),'domains'=>$domains,'aliases'=>$aliases,'brand_url'=>$v['brand_url']??'','press_url'=>$v['press_url']??''];
 }
 public static function registration(stdClass $input): ?array {
  require_once __DIR__.'/../c2/json.php';
  $name=$input->evidence_snapshot->scope->target->vendor??null;if(!is_string($name)||trim($name)===''||mb_strlen($name)>100||preg_match('/[<>\p{C}]/u',$name)){return null;}$hosts=[];$proofs=[];
  foreach($input->evidence_snapshot->sources??[] as $index=>$source){if(($source->role??'')!=='vendor_advisory'||($source->vendor_bulletin->detector->decision??'')!=='clear'){continue;}$url=$source->url??'';$p=parse_url($url);if(!$p||($p['scheme']??'')!=='https'||isset($p['user'])||isset($p['pass'])){continue;}$host=$p['host']??'';try{CDCA_Logo_HTTP::host($host);}catch(Throwable $e){continue;}$hosts[$host]=true;$proofs[]=['source_id'=>$source->id,'locator'=>'/evidence_snapshot/sources/'.$index.'/url','url'=>$url,'sha256'=>$source->vendor_bulletin->response_sha256??null];}
  $slug=trim(preg_replace('/[^a-z0-9]+/','-',strtolower($name)),'-');$id=substr($slug,0,35)?:'vendor';$id.='-'.substr(hash('sha256',mb_strtolower(trim($name))),0,8);
  return ['id'=>$id,'display_name'=>trim($name),'domains'=>array_slice(array_keys($hosts),0,8),'aliases'=>[],'brand_url'=>'','press_url'=>'','registration_status'=>'pending_owner_review','registered_from'=>['job_id'=>$input->job_id,'input_sha256'=>CDCA_C2_JSON::hash($input),'evidence_sha256'=>$input->evidence_sha256,'sources'=>$proofs],'created_at'=>time()];
 }
 public function locked(callable $fn): mixed {$f=$this->root.'/.lock';CDCA_Cover_Policy::need(!is_link($f),'BRANDING_STORAGE_UNAVAILABLE');$h=fopen($f,'c');CDCA_Cover_Policy::need($h!==false,'BRANDING_STORAGE_UNAVAILABLE');chmod($f,0600);if(!flock($h,LOCK_EX|LOCK_NB)){fclose($h);throw new RuntimeException('BRANDING_BUSY');}try{return $fn();}finally{flock($h,LOCK_UN);fclose($h);}}
 public function save(array $image): string {
  $sha=$image['sha256'];CDCA_Cover_Policy::need(preg_match('/^[a-f0-9]{64}$/D',$sha)&&hash_equals($sha,hash('sha256',$image['bytes']))&&($image['metadata_removed']??false)===true,'LOGO_HASH');return $this->locked(function()use($image,$sha){$file=$this->root.'/'.$sha.'.png';if(is_file($file)){CDCA_Cover_Policy::need(hash_equals($sha,hash_file('sha256',$file)),'LOGO_HASH');return $sha;}$size=0;$count=0;foreach(new DirectoryIterator($this->root) as $f){if($f->isDot()){continue;}CDCA_Cover_Policy::need(!$f->isLink()&&$f->isFile(),'BRANDING_STORAGE_UNAVAILABLE');$size+=$f->getSize();$count++;}CDCA_Cover_Policy::need($size+strlen($image['bytes'])<=134217728&&$count<2048&&disk_free_space($this->root)>536870912+strlen($image['bytes']),'BRANDING_CAPACITY');$tmp=$file.'.'.bin2hex(random_bytes(6)).'.tmp';$h=fopen($tmp,'x');CDCA_Cover_Policy::need($h!==false,'BRANDING_STORAGE_UNAVAILABLE');chmod($tmp,0600);try{CDCA_Cover_Policy::need(fwrite($h,$image['bytes'])===strlen($image['bytes'])&&fflush($h)&&fsync($h),'BRANDING_STORAGE_UNAVAILABLE');fclose($h);$h=null;CDCA_Cover_Policy::need(rename($tmp,$file),'BRANDING_STORAGE_UNAVAILABLE');}finally{if(is_resource($h)){fclose($h);}if(is_file($tmp)){unlink($tmp);}}return $sha;});
 }
 public function file(string $sha): string {CDCA_Cover_Policy::need(preg_match('/^[a-f0-9]{64}$/D',$sha)===1,'LOGO_HASH');$f=$this->root.'/'.$sha.'.png';CDCA_Cover_Policy::need(is_file($f)&&!is_link($f)&&realpath($f)===$f&&hash_equals($sha,hash_file('sha256',$f)),'LOGO_HASH');return $f;}
 public function approved(array $vendor): ?string {return ($vendor['logo']['status']??'')==='approved'?$this->file($vendor['logo']['sha256']):null;}
 public static function source(array $vendor,array $item): void {
  $sha=$item['sha256']??'';$rejected=isset($vendor['rejections'][$sha]);foreach(array_merge($vendor['candidate_history']??[],isset($vendor['candidate'])?[$vendor['candidate']]:[]) as $prior){if(($prior['status']??'')==='rejected'&&($prior['sha256']??null)===$sha){$rejected=true;}}CDCA_Cover_Policy::need(!$rejected,'LOGO_PREVIOUSLY_REJECTED');
  if(($item['origin']??'official')==='simple_icons'){CDCA_Cover_Policy::need(cdca_simple_icons()->verify($vendor,$item),'SIMPLE_ICONS_INTEGRITY');return;}
  if(($item['origin']??'')==='brand_library'){CDCA_Cover_Policy::need(CDCA_Logo_Brands::verify($vendor,$item),'BRAND_LOGOS_INTEGRITY');return;}
  CDCA_Logo_HTTP::url($item['source_url'],$vendor['domains']);CDCA_Cover_Policy::need(!CDCA_Logo_HTTP::versioned($item['source_url']),'LOGO_VERSIONED_DENIED');
 }
 public static function candidate(array $vendor,array $image,string $source,int $owner): array {self::source($vendor,['source_url'=>$source,'sha256'=>$image['sha256'],'origin'=>$image['origin']??'official','provenance'=>$image['provenance']??null]);$vendor['candidate']=['sha256'=>$image['sha256'],'source_url'=>$source,'status'=>'pending','created_at'=>time(),'submitted_by'=>$owner,'width'=>$image['width'],'height'=>$image['height'],'discovery'=>$image['discovery']??null,'origin'=>$image['origin']??'official','provenance'=>$image['provenance']??null];return $vendor;}
 public static function approve(array $vendor,int $owner,bool $confirmed): array {CDCA_Cover_Policy::need($confirmed&&($vendor['candidate']['status']??'')==='pending','LOGO_OWNER_REVIEW_REQUIRED');self::source($vendor,$vendor['candidate']);CDCA_Cover_Policy::need(($vendor['candidate']['origin']??'')!=='simple_icons'||isset($vendor['candidate']['provenance']['color']),'LOGO_COLOR_REQUIRED');if(isset($vendor['logo'])){$vendor['logo_history']=array_slice(array_merge($vendor['logo_history']??[],[$vendor['logo']+['superseded_at'=>time()]]),-10);}$vendor['logo']=$vendor['candidate']+['approved_by'=>$owner,'approved_at'=>time()];$vendor['logo']['status']='approved';if(isset($vendor['registration_status'])){$vendor['registration_status']='owner_reviewed';}unset($vendor['candidate']);return $vendor;}
 public static function match(array $catalogue,string $name): ?array {$key=mb_strtolower(trim($name));$found=[];foreach($catalogue as $v){foreach(array_merge([$v['display_name']],$v['aliases']) as $n){if(mb_strtolower(trim($n))===$key){$found[$v['id']]=$v;}}}return count($found)===1?array_values($found)[0]:null;}
 /**
  * The entry for a name, also when it is stored as "Fortinet, Inc." or as "Palo Alto Networks" for "Palo Alto": the exact name, the name
  * without legal forms, another name of the same brand. An entry with an approved logo goes before one without. Two approved logos on the
  * same step are no answer.
  */
 public static function find(array $catalogue,string $name): ?array {
  $exact=mb_strtolower(trim($name));if($exact===''){return null;}$key=CDCA_Logo_Brands::key($name);$brand=CDCA_Logo_Brands::named($name)['id']??null;$steps=[[],[],[]];
  foreach($catalogue as $v){$labels=array_merge([$v['display_name']],$v['aliases']);$step=2;$hit=$brand!==null&&(CDCA_Logo_Brands::of($v)['id']??null)===$brand;foreach($labels as $l){if(mb_strtolower(trim($l))===$exact){$step=0;break;}if($key!==''&&CDCA_Logo_Brands::key($l)===$key){$step=1;}}if($step<2||$hit){$steps[$step][$v['id']]=$v;}}
  foreach($steps as $found){$found=array_filter($found,static fn($v)=>($v['logo']['status']??'')==='approved');if($found){return count(array_unique(array_map(static fn($v)=>$v['logo']['sha256'],$found)))===1?reset($found):null;}}
  foreach($steps as $found){if($found){return count($found)===1?reset($found):null;}}return null;
 }
 /**
  * The logo of a cover. Cybersecurity: the vendor, and without a logo of the vendor the product under exactly its name. AI News: the
  * product ("Gemini 3.1 Pro" is Gemini), else the company.
  */
 public static function pick(array $catalogue,array $facts): ?array {
  // A brand the owner does not want keeps its entry, but its cover shows the name only, whatever was approved before.
  foreach($catalogue as $id=>$v){if(isset($v['logo'])&&CDCA_Logo_Brands::unwanted($v)){unset($catalogue[$id]['logo']);}}
  $ready=static fn(?array $v)=>($v['logo']['status']??'')==='approved';
  if(!isset($facts['logo'])){$v=self::find($catalogue,$facts['vendor']);if($facts['vendor']===''||$ready($v)){return $v;}$p=self::find($catalogue,$facts['product']);return $ready($p)?$p:$v;}
  $company=self::start($catalogue,$facts['logo']['company'])['vendor']??null;$own=array_flip(array_map('mb_strtolower',preg_split('/\s+/u',$facts['logo']['company'],-1,PREG_SPLIT_NO_EMPTY)));
  // Words of the company in front of the product name are passed over; a name after "for" or "with" is somebody else's.
  $words=preg_split('/\s+/u',trim(preg_replace('/\s(?:for|with|on|in|by|via|and|from|to)\s.*$/iu','',$facts['logo']['product'])),-1,PREG_SPLIT_NO_EMPTY);
  while($words){$hit=self::start($catalogue,implode(' ',$words));if($hit&&$hit['vendor']['id']!==($company['id']??null)){if($ready($hit['vendor'])){return $hit['vendor'];}break;}if(!$hit&&!isset($own[mb_strtolower($words[0])])){break;}$words=array_slice($words,$hit['words']??1);}
  return $company;
 }
 /** The longest name at the start of a text: "Qwen3-Coder Next" is Qwen, "Google Cloud Run" is Google Cloud. */
 private static function start(array $catalogue,string $text): ?array {
  $words=preg_split('/\s+/u',trim($text),-1,PREG_SPLIT_NO_EMPTY);
  for($n=min(6,count($words));$n>0;--$n){$name=implode(' ',array_slice($words,0,$n));foreach(array_unique([$name,preg_replace('/(?<=\p{L})[-‑]?[0-9][\p{L}\p{N}.]*(?:-[\p{L}\p{N}.-]*)?$/u','',$name),preg_replace('/(?<=\p{L})-[\p{L}\p{N}.-]*$/u','',$name)]) as $try){if(mb_strlen($try)>1&&($v=self::find($catalogue,$try))){return ['vendor'=>$v,'words'=>$n];}}}return null;
 }
 /** The logo on a finished cover of an approved article: it was approved once and nobody withdrew it. A newer logo changes nothing there. */
 public static function stands(array $catalogue,?string $id,?string $sha): bool {
  if($sha===null){return true;}$v=$catalogue[$id]??null;return $v!==null&&!isset($v['rejections'][$sha])&&((($v['logo']['status']??'')==='approved'&&$v['logo']['sha256']===$sha)||in_array($sha,array_column($v['logo_history']??[],'sha256'),true));
 }
}
