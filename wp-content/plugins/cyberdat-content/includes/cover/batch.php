<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
final class CDCA_Logo_Batch {
 public const OPTION='cdca_logo_batch_v1';public const PAUSE='cdca_logo_batch_paused_v1';public const VISIBLE='cdca_logo_visible_v1';
 public static function state(): array {wp_cache_delete(self::OPTION,'options');wp_cache_delete(self::PAUSE,'options');wp_cache_delete('notoptions','options');$s=get_option(self::OPTION,['enabled'=>false,'ids'=>[],'cursor'=>0,'owner'=>0,'processed'=>0]);$s['paused_by_owner']=(bool)get_option(self::PAUSE,false);$s['enabled']=$s['enabled']&&!$s['paused_by_owner'];return $s;}
 public static function research(): array {
  global $wpdb;$p=$wpdb->prefix.'cdra_';$rows=$wpdb->get_results("SELECT id,source,published,content_hash,JSON_EXTRACT(payload,'$.cisa_original') AS kev,JSON_EXTRACT(payload,'$.nvd_applicability') AS applicability FROM {$p}items WHERE active=1 AND source IN ('kev','nvd') ORDER BY id",ARRAY_A);cdca_need($wpdb->last_error==='','VENDOR_STATISTICS_UNAVAILABLE');$data=[];
  foreach($rows as $r){$data[]=['id'=>(int)$r['id'],'source'=>$r['source'],'published'=>$r['published'],'sha256'=>$r['content_hash'],'kev'=>json_decode($r['kev']??'null',true),'applicability'=>json_decode($r['applicability']??'null',true)];}
  $file=dirname(__DIR__,2).'/resources/c2/identity/source-domains.json';$registry=json_decode(file_get_contents($file),true,32,JSON_THROW_ON_ERROR);$seed=CDCA_Logo_Seed::build($data,$registry['entries'],time(),cdca_cover_catalogue()['vendors']);$seed['coverage']['registry_sha256']=hash_file('sha256',$file);$seed['coverage']['registry_version']=$registry['policy'];return $seed;
 }
 public static function seed(array $seed,int $owner): array {
  cdca_need(cdca_stage()&&current_user_can('manage_options'),'branding_owner_required');global $wpdb;$batchKey='cdca_logo_batch_'.substr(hash('sha256',$wpdb->prefix),0,20);cdca_need((int)$wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,0)',$batchKey))===1,'branding_busy');try{$c=cdca_cover_catalogue();$ids=[];
  $c=cdca_cover_catalogue_update($c['revision'],static function($c)use($seed,&$ids){foreach($seed['vendors'] as $entry){$match=CDCA_Logo_Library::match($c['vendors'],$entry['display_name']);$id=$match['id']??CDCA_Logo_Seed::id($entry['display_name']);if(isset($c['vendors'][$id])&&$match===null){continue;}$v=$match??['id'=>$id,'display_name'=>$entry['display_name'],'aliases'=>[],'domains'=>$entry['domains'],'brand_url'=>$entry['brand_url'],'press_url'=>$entry['press_url'],'registration_status'=>'pending_owner_review','created_at'=>time()];if(isset($v['candidate'])&&($v['candidate']['status']??'')==='pending'&&CDCA_Logo_HTTP::versioned($v['candidate']['source_url'])){$history=$v['candidate_history']??[];$history[]=$v['candidate']+['superseded_at'=>time(),'reason'=>'LOGO_VERSIONED_DENIED'];$v['candidate_history']=array_slice($history,-20);unset($v['candidate']);}$v['statistics']=['frequency'=>$entry['frequency'],'proofs'=>$entry['proofs'],'generated_at'=>$seed['coverage']['generated_at']];$c['vendors'][$id]=$v;$ids[]=$id;}return $c;});
  $state=['enabled'=>true,'ids'=>array_values(array_unique($ids)),'cursor'=>0,'owner'=>$owner,'processed'=>0,'generation'=>bin2hex(random_bytes(12)),'paused_by_owner'=>false,'coverage'=>$seed['coverage'],'started_at'=>time(),'last_at'=>null];update_option(self::OPTION,$state,false);update_option(self::PAUSE,false,false);return $state;}finally{$wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$batchKey));}
 }
 public static function tick(): array {
  cdca_need(cdca_stage()&&current_user_can('manage_options'),'branding_owner_required');$s=self::state();if(!isset($s['started_at'])||($s['paused_by_owner']??false)){return ['enabled'=>false,'processed'=>0];}global $wpdb;$key='cdca_logo_batch_'.substr(hash('sha256',$wpdb->prefix),0,20);if((int)$wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,0)',$key))!==1){return ['enabled'=>true,'busy'=>true];}
  try{$s=self::state();$initial=$s['generation'];foreach(cdca_cover_catalogue()['vendors'] as $id=>$v){if(!in_array($id,$s['ids'],true)&&!isset($v['logo'])&&!isset($v['candidate'])){$s['ids'][]=$id;$s['enabled']=true;}}update_option(self::OPTION,$s,false);$network=0;$processed=0;$start=microtime(true);while($s['enabled']&&$s['cursor']<count($s['ids'])&&$processed<25&&microtime(true)-$start<250){$id=$s['ids'][$s['cursor']];$c=cdca_cover_catalogue();$v=$c['vendors'][$id]??null;
    if($v&&!isset($v['logo'])&&!isset($v['candidate'])&&!isset($v['bulk_searched_at'])){
     // The owner's order: a coloured original of the package, then simple-icons, the web site of the vendor only if neither has one.
     try{cdca_cover_library_candidate($id,0);$c=cdca_cover_catalogue();$v=$c['vendors'][$id];}catch(Throwable $e){$code=preg_match('/^[A-Z][A-Z0-9_]{2,80}$/D',$e->getMessage())?$e->getMessage():'SIMPLE_ICONS_UNAVAILABLE';$c=cdca_cover_catalogue();$c=cdca_cover_catalogue_update($c['revision'],static function($x)use($id,$code){$x['vendors'][$id]['fallback_error']=$code;return $x;});$v=$c['vendors'][$id];}
     if(!isset($v['candidate'])&&$v['domains']!==[]){if($network>=2||microtime(true)-$start>130){break;}if($network>0){sleep(5);}++$network;cdca_cover_discover($id);$c=cdca_cover_catalogue();$v=$c['vendors'][$id];}
     $c=cdca_cover_catalogue();cdca_cover_catalogue_update($c['revision'],static function($x)use($id){$x['vendors'][$id]['bulk_searched_at']=time();return $x;});
    }
    $latest=self::state();if(($latest['generation']??null)!==$initial||($latest['paused_by_owner']??false)){break;}++$s['cursor'];++$s['processed'];++$processed;$s['last_at']=time();if($s['cursor']>=count($s['ids'])){$s['enabled']=false;$s['completed_at']=time();}update_option(self::OPTION,$s,false);
   }return ['enabled'=>$s['enabled'],'processed'=>$processed,'cursor'=>$s['cursor'],'total'=>count($s['ids']),'network_vendors'=>$network];
  }finally{$wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$key));}
 }
 /**
  * Every logo that came from simple-icons, black or not yet approved, gets its successor in colour as a candidate, a vendor without a logo
  * gets one if the package has it, and the brands of the owner's list are added. What came from a vendor's own site stays untouched, an
  * approved logo stays in use until the owner approves the new one, and a rejected picture does not come back. No network.
  */
 public static function colors(): array {
  cdca_need(cdca_stage()&&current_user_can('manage_options'),'branding_owner_required');$out=['added'=>[],'proposed'=>[],'already'=>0,'from_vendor_site'=>0,'rejected_before'=>0,'left_out_by_owner'=>0,'not_in_library'=>0,'failed'=>[]];$ready=[];$c=cdca_cover_catalogue();$vendors=$c['vendors'];
  foreach(CDCA_Logo_Brands::data()['brands'] as $b){if(!$b['new']||array_filter($vendors,static fn($v)=>(CDCA_Logo_Brands::of($v)['id']??null)===$b['id'])){continue;}
   $id=CDCA_Logo_Seed::id($b['names'][0]);if(isset($vendors[$id])){continue;}$vendors[$id]=['id'=>$id,'display_name'=>$b['names'][0],'domains'=>[],'aliases'=>array_slice($b['names'],1),'brand_url'=>'','press_url'=>'','registration_status'=>'pending_owner_review','registered_from'=>['brand_list'=>CDCA_Logo_Brands::data()['version']],'created_at'=>time()];$out['added'][$id]=$b['names'][0];}
  $site=static fn(?array $x)=>$x!==null&&!in_array($x['origin']??'official',['simple_icons','brand_library'],true)&&($x['status']??'')!=='rejected';
  foreach($vendors as $id=>$v){
   if(CDCA_Logo_Brands::unwanted($v)){++$out['left_out_by_owner'];continue;}
   if($site($v['logo']??null)||$site($v['candidate']??null)){++$out['from_vendor_site'];continue;}
   try{$image=CDCA_Logo_Brands::image($v);}catch(Throwable $e){$out['failed'][$v['display_name']]=$e->getMessage();continue;}
   if($image===null){++$out['not_in_library'];continue;}$sha=$image['sha256'];
   if(($v['logo']['sha256']??'')===$sha||(($v['candidate']['sha256']??'')===$sha&&$v['candidate']['status']==='pending')){++$out['already'];continue;}
   try{CDCA_Logo_Library::candidate($v,$image,$image['source_url'],0);}catch(Throwable $e){if($e->getMessage()==='LOGO_PREVIOUSLY_REJECTED'){++$out['rejected_before'];}else{$out['failed'][$v['display_name']]=$e->getMessage();}continue;}
   cdca_logo_library()->save($image);$ready[$id]=$image;$out['proposed'][$id]=$v['display_name'];
  }
  if($out['added']||$ready){cdca_cover_catalogue_update($c['revision'],static function($x)use($vendors,$out,$ready){foreach($out['added'] as $id=>$name){$x['vendors'][$id]=$vendors[$id];}foreach($ready as $id=>$image){$x['vendors'][$id]=cdca_logo_successor($x['vendors'][$id],$image,0);}return $x;});}
  return $out;
 }
 /** The approved logos of vendors' own sites that can hardly be seen on a cover: [id => [name, share that can be seen, library has another]]. */
 public static function dark(): array {
  $known=get_option(self::VISIBLE,[]);$known=is_array($known)?$known:[];$now=[];$out=[];
  foreach(cdca_cover_catalogue()['vendors'] as $id=>$v){$l=$v['logo']??null;if(($l['status']??'')!=='approved'||in_array($l['origin']??'official',['simple_icons','brand_library'],true)){continue;}
   try{$share=$now[$l['sha256']]=$known[$l['sha256']]??round(CDCA_Logo_Brands::visible(cdca_logo_library()->file($l['sha256'])),3);}catch(Throwable $e){continue;}
   if($share<CDCA_Logo_Brands::MIN_VISIBLE){$out[$id]=['name'=>$v['display_name'],'visible'=>$share,'source_url'=>$l['source_url'],'in_library'=>CDCA_Logo_Brands::has($v)];}}
  if($now!=$known){update_option(self::VISIBLE,$now,false);}uasort($out,static fn($a,$b)=>$a['visible']<=>$b['visible']);return $out;
 }
 public static function approve(array $selected,int $revision,int $owner,bool $confirmed): array {
  cdca_need(cdca_stage()&&current_user_can('manage_options')&&$owner===get_current_user_id(),'branding_owner_required');cdca_need($confirmed&&count($selected)>0&&count($selected)<=512,'LOGO_OWNER_REVIEW_REQUIRED');
  return cdca_cover_catalogue_update($revision,static function($c)use($selected,$owner){foreach($selected as $id=>$sha){cdca_need(is_string($id)&&is_string($sha)&&isset($c['vendors'][$id]['candidate'])&&hash_equals($sha,$c['vendors'][$id]['candidate']['sha256']),'branding_revision_conflict');$v=$c['vendors'][$id];cdca_logo_library()->file($sha);$c['vendors'][$id]=CDCA_Logo_Library::approve($v,$owner,true);}return $c;});
 }
}
function cdca_logo_batch_owner(array $v): void {
 cdca_cover_owner($v['_wpnonce']??'');$op=$v['operation']??'';
 if($op==='seed'){CDCA_Logo_Batch::seed(CDCA_Logo_Batch::research(),get_current_user_id());}
 elseif($op==='pause'){update_option(CDCA_Logo_Batch::PAUSE,true,false);$s=CDCA_Logo_Batch::state();$s['enabled']=false;$s['paused_by_owner']=true;update_option(CDCA_Logo_Batch::OPTION,$s,false);}
 elseif($op==='approve'){CDCA_Logo_Batch::approve($v['selected']??[],(int)($v['revision']??-1),get_current_user_id(),($v['official_unmodified']??'')==='1');if(cdca_cover_active()){cdca_cover_service(new CDCA_Store())->rebuildVendors(array_keys($v['selected']));}}
 elseif($op==='colors'){set_time_limit(300);CDCA_Logo_Batch::colors();}
 else{throw new RuntimeException('LOGO_OPERATION');}
}
/** A new candidate; the one before it goes to the history. */
function cdca_logo_successor(array $vendor,array $image,int $owner): array {
 if(isset($vendor['candidate'])){$old=$vendor['candidate'];if(($old['status']??'')==='rejected'){$vendor['rejections'][$old['sha256']]=['source_url'=>$old['source_url'],'by'=>$old['rejected_by']??0,'at'=>$old['rejected_at']??time()];}$vendor['candidate_history']=array_slice(array_merge($vendor['candidate_history']??[],[$old+['superseded_at'=>time()]]),-20);unset($vendor['candidate']);}
 $vendor=CDCA_Logo_Library::candidate($vendor,$image,$image['source_url'],$owner);unset($vendor['search_error'],$vendor['fallback_error']);return $vendor;
}
/** The logo of the package for one vendor as a candidate. False: the package has none, or it is there already. */
function cdca_cover_library_candidate(string $id,int $owner): bool {
 $c=cdca_cover_catalogue();$v=$c['vendors'][$id]??null;cdca_need($v!==null,'vendor_unknown');$image=CDCA_Logo_Brands::image($v);if($image===null||($v['logo']['sha256']??'')===$image['sha256']||(($v['candidate']['sha256']??'')===$image['sha256']&&($v['candidate']['status']??'')==='pending')){return false;}
 CDCA_Logo_Library::candidate($v,$image,$image['source_url'],$owner);cdca_logo_library()->save($image);cdca_cover_catalogue_update($c['revision'],static function($x)use($id,$image,$owner){$x['vendors'][$id]=cdca_logo_successor($x['vendors'][$id],$image,$owner);return $x;});return true;
}
function cdca_logo_batch_controls(array $c): void {
 $s=CDCA_Logo_Batch::state();echo '<p>Background discovery: '.esc_html($s['enabled']?'running':'paused/completed').' · '.esc_html($s['cursor']).'/'.esc_html(count($s['ids'])).'. No logo is approved automatically. Pause discovery before selecting a batch; refresh if candidates changed.</p>';
 if(isset($s['coverage'])){echo '<p>Statistics: '.esc_html($s['coverage']['kev_unique_vendors']).' KEV vendors; stored NVD CPE coverage '.esc_html($s['coverage']['stored_nvd_with_usable_cpe']).'/'.esc_html($s['coverage']['stored_nvd_rows_in_window']).'. This is not a complete global three-year NVD ranking.</p>';}
 echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_logo_batch">';wp_nonce_field('cdca_branding_owner');echo '<button class="button" name="operation" value="seed">Refresh statistics and start background search</button> <button class="button" name="operation" value="pause">Pause logo search</button></form>';
 $new=count(array_filter($c['vendors'],static fn($v)=>($v['candidate']['status']??'')==='pending'));$dark=CDCA_Logo_Batch::dark();
 echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_logo_batch">';wp_nonce_field('cdca_branding_owner');echo '<p>Цветные логотипы лежат в самом плагине. Кнопка предложит их вам, на обложку они попадут только после вашего одобрения.</p><button class="button" name="operation" value="colors">Предложить цветные логотипы</button></form>';
 if($dark){echo '<details class="cdca-logo-dark" open><summary><strong>Одобрены, но на тёмной обложке почти не видны: '.count($dark).'</strong></summary><p>Они взяты с сайтов производителей и сами не меняются. У отмеченных «есть цветной» нажмите в карточке «Взять цветной из набора».</p><ul>';foreach($dark as $id=>$d){echo '<li><a href="#cdca-vendor-'.esc_attr($id).'">'.esc_html($d['name']).'</a>'.($d['in_library']?' · есть цветной':'').'</li>';}echo '</ul></details>';}
 echo '<h2>Ждут вашего решения: '.esc_html($new).'</h2>';
 echo '<form id="cdca-logo-bulk-approve" method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_logo_batch"><input type="hidden" name="operation" value="approve"><input type="hidden" name="revision" value="'.esc_attr($c['revision']).'">';wp_nonce_field('cdca_branding_owner');echo '<p><label><input required type="checkbox" name="official_unmodified" value="1"> I looked at every selected logo: it is the mark of that vendor and has its original colours, or is white where these cannot be seen on a cover.</label></p><p><label><input type="checkbox" onchange="document.querySelectorAll(\'input[form=cdca-logo-bulk-approve]:not([disabled])\').forEach(b=>{b.checked=this.checked})"> Отметить все, что ждут решения</label></p><button class="button button-primary">Approve selected</button></form>';
}
function cdca_logo_batch_candidate(array $v): void {
 $item=$v['candidate']??null;if(!$item||($item['status']??'')!=='pending'){return;}try{CDCA_Logo_Library::source($v,$item);$ok=true;}catch(Throwable $e){$ok=false;}
 echo '<p><label><input form="cdca-logo-bulk-approve" type="checkbox" name="selected['.esc_attr($v['id']).']" value="'.esc_attr($item['sha256']).'"'.($ok?'':' disabled').'> Select for owner approval</label></p>';
 if(($item['origin']??'')==='brand_library'){$p=$item['provenance'];echo '<p>'.esc_html($p['package'].' '.$p['version'].' · '.$p['library_license'].($p['tone']==='white'?' · white: the original colour cannot be seen on a cover':'')).'</p>';}
 if(($item['origin']??'official')==='simple_icons'){$p=$item['provenance'];echo '<p>Simple Icons '.esc_html($p['version']).' · '.esc_html($p['library_license']).'</p><p>Icon license: '.esc_html(isset($p['icon_license'])?json_encode($p['icon_license'],JSON_UNESCAPED_SLASHES):'not provided — verify brand rights and guidelines').'</p><p>Brand source: <a rel="noopener noreferrer" href="'.esc_url($p['official_source']).'">'.esc_html($p['official_source']).'</a></p>';}
 if(!$ok){echo '<p>This candidate requires replacement (versioned/unsafe or invalid provenance).</p>';}
}
if(defined('WP_CLI')&&WP_CLI&&class_exists('WP_CLI')){WP_CLI::add_command('cyberdat-content vendor-logos',static function($args){cdca_need(cdca_stage()&&current_user_can('manage_options'),'branding_owner_required');$op=$args[0]??'status';$v=match($op){'seed'=>CDCA_Logo_Batch::seed(CDCA_Logo_Batch::research(),get_current_user_id()),'tick'=>CDCA_Logo_Batch::tick(),'status'=>CDCA_Logo_Batch::state(),'colors'=>CDCA_Logo_Batch::colors(),'dark'=>CDCA_Logo_Batch::dark(),default=>throw new RuntimeException('LOGO_OPERATION')};WP_CLI::line(json_encode($v,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES));});}
