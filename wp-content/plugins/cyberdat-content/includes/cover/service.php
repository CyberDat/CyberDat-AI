<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Private generated pairs; all mutations follow job row -> cover filesystem lock. No publication operation. */
final class CDCA_Cover_Service {
 public function __construct(public readonly CDCA_Store $store,public readonly CDCA_C2_Images $images,public readonly CDCA_Logo_Library $logos,public readonly string $root){$test=defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli';CDCA_Cover_Policy::need(($test||$root==='/var/lib/cyberdat-staging/content-c2/covers')&&realpath($root)===$root&&is_dir($root)&&!is_link($root)&&(fileperms($root)&0077)===0,'COVER_STORAGE_UNAVAILABLE');}
 private function lock(callable $fn): mixed {$f=$this->root.'/.lock';CDCA_Cover_Policy::need(!is_link($f),'COVER_STORAGE_UNAVAILABLE');$h=fopen($f,'c');CDCA_Cover_Policy::need($h!==false,'COVER_STORAGE_UNAVAILABLE');chmod($f,0600);for($end=microtime(true)+2;!flock($h,LOCK_EX|LOCK_NB);usleep(10000)){if(microtime(true)>=$end){fclose($h);throw new RuntimeException('COVER_BUSY');}}try{return $fn();}finally{flock($h,LOCK_UN);fclose($h);}}
 private function path(int $job): string {CDCA_Cover_Policy::need($job>0,'COVER_JOB');return $this->root.'/cover-'.$job.'.json';}
 private function read(int $job): ?array {$p=$this->path($job);if(!is_file($p)){return null;}CDCA_Cover_Policy::need(!is_link($p)&&filesize($p)<=32768,'COVER_INTEGRITY');return json_decode(file_get_contents($p),true,32,JSON_THROW_ON_ERROR);}
 private function write(string $name,string $bytes): void {$p=$this->root.'/'.$name;CDCA_Cover_Policy::need(dirname($p)===$this->root&&!is_link($p),'COVER_INTEGRITY');$size=0;$count=0;foreach(new DirectoryIterator($this->root) as $f){if($f->isDot()){continue;}CDCA_Cover_Policy::need(!$f->isLink()&&$f->isFile(),'COVER_INTEGRITY');$size+=$f->getSize();$count++;}CDCA_Cover_Policy::need($size+strlen($bytes)<=536870912&&$count<1000&&disk_free_space($this->root)>536870912+strlen($bytes),'COVER_CAPACITY');$tmp=$p.'.'.bin2hex(random_bytes(6)).'.tmp';$h=fopen($tmp,'x');CDCA_Cover_Policy::need($h!==false,'COVER_STORAGE_UNAVAILABLE');chmod($tmp,0600);try{CDCA_Cover_Policy::need(fwrite($h,$bytes)===strlen($bytes)&&fflush($h)&&fsync($h),'COVER_STORAGE_UNAVAILABLE');fclose($h);$h=null;CDCA_Cover_Policy::need(rename($tmp,$p),'COVER_STORAGE_UNAVAILABLE');}finally{if(is_resource($h)){fclose($h);}if(is_file($tmp)){unlink($tmp);}}}
 public function inputs(int $job,int $version,string $hash,bool $readApproved=false): array {
  $j=$this->store->read($job);
  if($readApproved&&$j['status']==='approved'){
   $v=$this->store->db->get_row($this->store->db->prepare("SELECT * FROM {$this->store->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1",$job),ARRAY_A);
   CDCA_Cover_Policy::need(!$this->store->db->last_error&&!(int)$j['is_test']&&$v&&!(int)$v['is_mock']&&(int)$v['version']===$version&&hash_equals($v['document_hash'],$hash),'COVER_SNAPSHOT');
   $d=json_decode($v['document'],true);$q=json_decode($v['quality'],true);CDCA_Cover_Policy::need(is_array($d)&&in_array($d['schema']??'',['cyberdat-content-document/4','cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8','cyberdat-ai-news-document/1'],true)&&($q['server_checks']['facts_valid']??false)===true&&hash_equals($hash,CDCA_C2_JSON::hash(CDCA_C2_JSON::object($d))),'COVER_SNAPSHOT');
  }else{[$j,$v]=$this->images->target($job,$version,$hash);}
$doc=json_decode($v['document'],true);$quality=json_decode($v['quality'],true);$snap=cdca_admin_version_snapshot($this->store,$job,$quality);CDCA_Cover_Policy::need(is_array($snap),'COVER_SNAPSHOT');$selected=$this->images->selected($job,$version,$hash);if(in_array($doc['schema']??'',['cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8'],true)){$doc=cdca_story_cover_document($doc,$snap);}return [$doc,$snap,$selected,$v];}
 /** Everything a cover is made of, and its signature. */
 private function plan(int $job,int $version,string $hash,?string $line,?string $templateChoice,?string $made=null): array {
  [$doc,$snap,$selected]=$this->inputs($job,$version,$hash);$facts=CDCA_Cover_Policy::facts($doc,$snap);$catalogue=cdca_cover_catalogue()['vendors'];$vendor=CDCA_Logo_Library::pick($catalogue,$facts);$logo=$vendor?$this->logos->approved($vendor):null;$logoSha=$logo?basename($logo,'.png'):null;$s=$selected['selection'];$style=$selected['variant']['section_style'];$current=$this->read($job);$line=CDCA_Cover_Policy::line($line??($current&&($current['revision']??'')===CDCA_Cover_Policy::REVISION&&$current['document_sha256']===$hash?$current['line']:CDCA_Cover_Policy::documentLine($doc,$facts['product'],$snap)));
  $facts['panels']=CDCA_Cover_Panels::collect($doc,$snap,$style,$facts);$short=$facts;$templateChoice=CDCA_Cover_Panels::choice($templateChoice??($current&&($current['revision']??'')===CDCA_Cover_Policy::REVISION&&$current['document_sha256']===$hash?($current['template_choice']??'auto'):'auto'));$facts=self::named($doc,$snap,$short,$catalogue,[$line,$style,$logo,$templateChoice]);$template=$made??CDCA_Cover_Render::template($facts,$line,$style,$logo,$templateChoice);
  $signature=hash('sha256',json_encode([CDCA_Cover_Policy::REVISION,$job,$version,$hash,$s['batch_id'],$s['variant_id'],hash_file('sha256',$selected['hero_path']),hash_file('sha256',$selected['social_path']),$facts,$line,$style,$templateChoice,$template,$vendor['id']??null,$logoSha,hash_file('sha256',dirname(__DIR__,2).'/resources/cover/ASSETS.json')]));
  return [$facts,$line,$style,$vendor,$logo,$logoSha,$selected,$signature,$templateChoice,$template];
 }
 /** The facts with the name the picture shows, where that is more than the product alone. $on: line, style, logo and template of a picture; a longer name that would cost it the logo, a version or its template stays short. */
 private static function named(array $doc,array $snap,array $facts,array $catalogue,array $on=[]): array {
  // The picture of an investigation names its publisher, an AI story has its company already.
  if($facts['vendor']===''||$facts['product']!==($snap['story_support']['product']??$facts['product'])){return $facts;}$name=CDCA_Cover_Policy::fullName($facts['vendor'],$facts['product'],$catalogue);if($name===$facts['product']){return $facts;}$long=['title'=>$name]+$facts;
  if($on){[$line,$style,$logo,$choice]=$on;$shape=static function(array $f)use($line,$style,$logo,$choice): array {$out=[CDCA_Cover_Render::template($f,$line,$style,$logo,$choice)];foreach([[1600,900],[1200,630]] as [$w,$h]){$l=CDCA_Cover_Render::layout($f,$line,$w,$h,$logo);$out[]=[$l['vendor_logo']!==null,implode(' ',array_column($l['chips'],'text'))];}return $out;};
   try{$was=$shape($facts);}catch(RuntimeException $e){$was=null;}try{if(mb_strlen($name)>180||$was!==null&&$shape($long)!==$was){return $facts;}}catch(RuntimeException $e){return $facts;}}
  return $long;
 }
 /**
  * A draft from before the day the picture named the company gets the same picture with the full name. Its line, background and template
  * stay. Nothing else is a reason to touch a finished cover here. @return array the cover as it is now
  */
 public function rename(array $c): array {
  $job=$c['job'];$catalogue=cdca_cover_catalogue()['vendors'];[$doc,$snap]=$this->inputs($job,$c['version'],$c['document_sha256']);$want=self::named($doc,$snap,CDCA_Cover_Policy::facts($doc,$snap),$catalogue)['title']??null;if($want===($c['facts']['title']??null)){return $c;}
  [$facts,,,,,,,$signature]=$this->plan($job,$c['version'],$c['document_sha256'],$c['line'],$c['template_choice']??'auto');if(($facts['title']??null)===($c['facts']['title']??null)||$signature===$c['signature']){return $c;}
  return $this->build($job,$c['version'],$c['document_sha256'],$c['line'],$c['template_choice']??'auto');
 }
 /** The logo on the cover of a published article, null without one (also where a long name took its place): what was approved with it, as long as nobody withdrew it. */
 public function approvedLogo(int $job,int $version,string $hash): ?string {
  $c=$this->read($job);if(!$c||$c['status']!=='approved'||$c['version']!==$version||!hash_equals($c['document_sha256'],$hash)||($c['logo_sha256']??null)===null||empty($c['outputs']['hero']['layout']['vendor_logo'])||!CDCA_Logo_Library::stands(cdca_cover_catalogue()['vendors'],$c['vendor_id'],$c['logo_sha256'])){return null;}return $this->logos->file($c['logo_sha256']);
 }
 /**
  * The owner corrected the text and nothing the cover shows has changed: the same pixels stand for the new version, and an
  * approval goes with them. Anything else in the plan, and there is nothing to take along: null, build it anew.
  */
 public function carry(array $old,int $version,string $hash): ?array {
  $job=$old['job'];[$facts,$line,$style,$vendor,,$logoSha,$selected,$signature,$choice,$template]=$this->plan($job,$version,$hash,$old['line'],$old['template_choice']??'auto',$old['template']);$new=$selected['selection'];$was=$old['background'];
  $now=json_decode(json_encode([$facts,$line,$style,$vendor['id']??null,$logoSha,$choice,$template,$new['batch_id'],$new['variant_id']]),true);
  if(json_encode($now)!==json_encode([$old['facts'],$old['line'],$old['style'],$old['vendor_id'],$old['logo_sha256'],$old['template_choice']??'auto',$old['template'],$was['batch_id'],$was['variant_id']])){return null;}
  return $this->lock(function()use($job,$old,$version,$hash,$signature,$new){CDCA_Cover_Policy::need(($this->read($job)['signature']??'')===$old['signature'],'COVER_REBUILD_REQUIRED');$this->verifyFiles($old);$c=array_merge($old,['version'=>$version,'document_sha256'=>$hash,'signature'=>$signature,'background'=>$new]);$this->write('cover-'.$job.'.json',json_encode($c,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES));return $c;});
 }
 /** What puts the cover of this job back as it is now, if the change of the text fails after it was written. */
 public function undo(int $job): callable {$p=$this->path($job);$old=is_file($p)&&!is_link($p)?file_get_contents($p):null;return fn()=>$this->lock(function()use($job,$p,$old){if($old!==null){$this->write('cover-'.$job.'.json',$old);}elseif(is_file($p)){unlink($p);}});}
 public function build(int $job,int $version,string $hash,?string $line=null,?string $templateChoice=null): array {
  [$facts,$line,$style,$vendor,$logo,$logoSha,$selected,$signature,$templateChoice,$template]=$this->plan($job,$version,$hash,$line,$templateChoice);
  return $this->lock(function()use($job,$version,$hash,$facts,$line,$style,$vendor,$logo,$logoSha,$selected,$signature,$templateChoice,$template){$old=$this->read($job);if($old&&hash_equals($signature,$old['signature'])){$this->verifyFiles($old);return $old;}$outputs=[];foreach(['hero','social'] as $r){$image=CDCA_Cover_Render::compose($selected[$r.'_path'],$facts,$line,$style,$logo,$template);$name='j'.$job.'v'.$version.'-'.$signature.'-'.$r.'.webp';$this->write($name,$image['bytes']);unset($image['bytes']);$outputs[$r]=$image+['file'=>$name];}$state=['template_choice'=>$templateChoice,'template'=>$template,'revision'=>CDCA_Cover_Policy::REVISION,'job'=>$job,'version'=>$version,'document_sha256'=>$hash,'signature'=>$signature,'background'=>$selected['selection'],'vendor_id'=>$vendor['id']??null,'logo_sha256'=>$logoSha,'line'=>$line,'style'=>$style,'facts'=>$facts,'outputs'=>$outputs,'status'=>'needs_review','created_at'=>time(),'approved_by'=>null,'approved_at'=>null];$encoded=json_encode($state,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);CDCA_Cover_Policy::need(strlen($encoded)<=32000,'COVER_MANIFEST_TOO_LARGE');$this->write('cover-'.$job.'.json',$encoded);return $state;});
 }
 /** Would the cover build? Nothing is drawn or written. @return array{0:string,1:string} the line it would carry, and '' or the code that stops it */
 public function trial(int $job,int $version,string $hash): array {
  $current=$this->read($job);$line=$current&&($current['revision']??'')===CDCA_Cover_Policy::REVISION&&$current['document_sha256']===$hash?$current['line']:'';
  try{
   if($line===''){[$doc,$snap]=$this->inputs($job,$version,$hash);$line=CDCA_Cover_Policy::documentLine($doc,CDCA_Cover_Policy::facts($doc,$snap)['product'],$snap);}
   [$facts,$made,,,$logo]=$this->plan($job,$version,$hash,$line,null);foreach([[1600,900],[1200,630]] as [$w,$h]){CDCA_Cover_Render::layout($facts,$made,$w,$h,$logo);}return [$made,''];
  }catch(RuntimeException $e){return [$line,$e->getMessage()];}
 }
 private function verifyFiles(array $c): void {foreach(['hero','social'] as $r){$f=$this->root.'/'.($c['outputs'][$r]['file']??'');CDCA_Cover_Policy::need(dirname($f)===$this->root&&is_file($f)&&!is_link($f)&&realpath($f)===$f&&hash_equals($c['outputs'][$r]['sha256'],hash_file('sha256',$f)),'COVER_INTEGRITY');}}
 /** A draft shows the logo the library has now. The cover of an approved article keeps the one it was approved with. */
 private function sameLogo(array $c,bool $final,string $code): void {
  $vendors=cdca_cover_catalogue()['vendors'];if($final){CDCA_Cover_Policy::need(CDCA_Logo_Library::stands($vendors,$c['vendor_id'],$c['logo_sha256']),$code);return;}
  $vendor=CDCA_Logo_Library::pick($vendors,$c['facts']);$logo=$vendor?$this->logos->approved($vendor):null;CDCA_Cover_Policy::need($logo===null&&$c['logo_sha256']===null||($vendor['id']??null)===$c['vendor_id']&&($logo?basename($logo,'.png'):null)===$c['logo_sha256'],$code);
 }
 public function current(int $job,int $version,string $hash,bool $approved=false): array {
  [,,$selected]=$this->inputs($job,$version,$hash,true);$final=$this->store->read($job)['status']==='approved';$approved=$approved||$final;$c=$this->read($job);CDCA_Cover_Policy::need($c&&($c['revision']??'')===CDCA_Cover_Policy::REVISION&&$c['version']===$version&&hash_equals($c['document_sha256'],$hash)&&$c['background']===$selected['selection'],'COVER_REBUILD_REQUIRED');$this->sameLogo($c,$final,'COVER_REBUILD_REQUIRED');$this->verifyFiles($c);CDCA_Cover_Policy::need(!$approved||$c['status']==='approved','COVER_EDITOR_APPROVAL_REQUIRED');return $c;
 }
 public function approve(int $job,int $version,string $hash,string $signature,int $editor): array {$this->images->target($job,$version,$hash);$c=$this->current($job,$version,$hash);return $this->lock(function()use($job,$signature,$editor,$c){$fresh=$this->read($job);CDCA_Cover_Policy::need(hash_equals($fresh['signature'],$signature)&&$fresh['signature']===$c['signature'],'COVER_REBUILD_REQUIRED');$fresh['status']='approved';$fresh['approved_by']=$editor;$fresh['approved_at']=time();$this->write('cover-'.$job.'.json',json_encode($fresh,JSON_THROW_ON_ERROR));return $fresh;});}
 public function file(array $c,string $rendition): array {CDCA_Cover_Policy::need(in_array($rendition,['hero','social'],true),'COVER_RENDITION');$this->verifyFiles($c);return ['path'=>$this->root.'/'.$c['outputs'][$rendition]['file'],'mime'=>'image/webp','sha256'=>$c['outputs'][$rendition]['sha256']];}
 public function publishedFile(int $job,int $version,string $hash,string $rendition): array {$j=$this->store->read($job);CDCA_Cover_Policy::need($j['status']==='approved','COVER_NOT_PUBLIC');$v=$this->store->db->get_row($this->store->db->prepare("SELECT * FROM {$this->store->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1",$job),ARRAY_A);CDCA_Cover_Policy::need($v&&(int)$v['version']===$version&&hash_equals($v['document_hash'],$hash)&&(json_decode($v['quality'],true)['server_checks']['facts_valid']??false)===true,'COVER_NOT_PUBLIC');$c=$this->read($job);CDCA_Cover_Policy::need($c&&($c['revision']??'')===CDCA_Cover_Policy::REVISION&&$c['status']==='approved'&&$c['version']===$version&&hash_equals($c['document_sha256'],$hash),'COVER_NOT_PUBLIC');$selected=$this->images->selected($job,$version,$hash);CDCA_Cover_Policy::need($c['background']===$selected['selection'],'COVER_NOT_PUBLIC');$this->sameLogo($c,true,'COVER_NOT_PUBLIC');return $this->file($c,$rendition);}
 /** The covers of the drafts these vendors are on now, or belong on. An approved article keeps its cover. */
 public function rebuildVendors(array $ids): array {
  $out=[];$vendors=cdca_cover_catalogue()['vendors'];$ids=array_fill_keys($ids,true);
  foreach(glob($this->root.'/cover-*.json') as $f){
   $c=json_decode(file_get_contents($f),true);$was=isset($ids[$c['vendor_id']??'']);try{if($this->store->read($c['job'])['status']==='approved'){if($was){$out[$c['job']]='kept';}continue;}[$doc,$snap]=$this->inputs($c['job'],$c['version'],$c['document_sha256']);$now=CDCA_Logo_Library::pick($vendors,CDCA_Cover_Policy::facts($doc,$snap));}catch(Throwable $e){if($was){$out[$c['job']]='rebuild_required';}continue;}
   if(!$was&&!isset($ids[$now['id']??''])){continue;}try{$this->store->tx(fn()=>$this->build($c['job'],$c['version'],$c['document_sha256']));$out[$c['job']]='rebuilt_needs_review';}catch(Throwable $e){$out[$c['job']]='rebuild_required';}
  }return $out;
 }
 public function rebuildVendor(string $id): array {return $this->rebuildVendors([$id]);}
}
