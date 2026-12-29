<?php
/** Editor-only WordPress drafts, never a worker or publication interface. No schema changes. */
defined('ABSPATH') || exit;
require_once __DIR__.'/article-render.php';
require_once __DIR__.'/image-editor.php';
function cdca_preview_can_edit(){return current_user_can('edit_posts')&&current_user_can('edit_others_posts');}
function cdca_preview_nonce_action($id,$version){return 'cdca_c2_preview_'.$id.'_'.$version;}
function cdca_preview_text($text){
 // Entities keep model text out of HTML, shortcode and auto-embed parsers too.
 return str_replace(['[',']',':'],['&#91;','&#93;','&#58;'],esc_html((string)$text));
}
function cdca_preview_category($template){
 $mapping=get_option('cdca_c2_preview_categories',['news'=>'threat-intelligence','threat'=>'threat-intelligence','vulnerability'=>'threat-intelligence','paper'=>'cybersecurity-fundamentals','ai'=>'ai-security']);
 cdca_need(is_array($mapping)&&isset($mapping[$template])&&is_string($mapping[$template]),'preview_category_missing');
 $term=get_term_by('slug',$mapping[$template],'category');cdca_need($term&&!is_wp_error($term),'preview_category_missing');return (int)$term->term_id;
}
function cdca_preview_owned($post_id){return get_post_meta($post_id,'_cdca_c2_preview',true)==='1';}
function cdca_preview_meta_caps($caps,$cap,$user_id,$args){
 if(in_array($cap,['read_post','edit_post','delete_post'],true)&&!empty($args[0])&&cdca_preview_owned((int)$args[0])){
  $user=get_userdata($user_id);if(!$user||!user_can($user,'edit_posts')||!user_can($user,'edit_others_posts')){return ['do_not_allow'];}
 }
 return $caps;
}
function cdca_preview_linked($store,$job_id){
 return $store->db->get_results($store->db->prepare("SELECT DISTINCT p.ID,p.post_status,p.post_type FROM {$store->db->posts} p JOIN {$store->db->postmeta} m ON m.post_id=p.ID WHERE m.meta_key='_cdca_c2_job_id' AND m.meta_value=%s ORDER BY p.ID LIMIT 2",(string)$job_id),ARRAY_A);
}
/** Render only stored, validated source URLs; never model HTML or new requests. */
function cdca_preview_attribution_links($document,$snapshot,$field){
 $sources=[];foreach($snapshot['sources'] as $s){$sources[$s['id']]=$s;}$links=[];
 foreach($document['attributions']??[] as $a){if(($a['field']??'')!==$field||!isset($sources[$a['source_id']??''])){continue;}$s=$sources[$a['source_id']];$url=esc_url($s['url'],['https']);if($url!==''){$links[$s['id']]='<a href="'.$url.'" rel="noopener noreferrer">'.cdca_preview_text($s['title']).'</a>';}}
 return $links?'<p class="cdca-source-attribution">Sources: '.implode(' · ',$links).'</p>':'';
}
function cdca_preview_content($document,$snapshot,$options=[]){
 if(cdca_article_v3($document)){return cdca_article_render($document,$snapshot,$options);}
 $html='<p class="cdca-ai-draft-warning"><strong>AI-assisted draft — not reviewed</strong></p><p>'.nl2br(cdca_preview_text($document['dek']??$document['hook']??$document['summary'])).'</p>'.cdca_preview_attribution_links($document,$snapshot,'/summary');
 $labels=['confirmed_facts'=>'Confirmed facts','technical_analysis'=>'Technical analysis','recommendations'=>'Recommendations','uncertainties'=>'Uncertainties','what_happened'=>'What happened','in_practice'=>'In practice — illustration','who_is_affected'=>'Who is affected','what_to_do'=>'What to do'];
 foreach($document['sections'] as $index=>$section){cdca_need(isset($labels[$section['id']]),'preview_section');$html.='<h2>'.$labels[$section['id']].'</h2><p>'.nl2br(cdca_preview_text($section['body'])).'</p>'.cdca_preview_attribution_links($document,$snapshot,'/sections/'.$index.'/body');}
 $sources=[];foreach($snapshot['sources'] as $source){$sources[$source['id']]=$source;}
 $html.='<h2>Sources</h2><ol>';
 foreach($document['sources'] as $reference){
  $source=$sources[$reference['source_id']]??null;cdca_need($source!==null,'preview_source_missing');$url=esc_url($source['url'],['https']);cdca_need($url!=='','preview_source_url');
  $html.='<li><a href="'.$url.'" rel="noopener noreferrer">'.cdca_preview_text($source['title']).'</a> — '.cdca_preview_text($source['publisher']).'</li>';
 }
 return $html.'</ol>';
}
/** Fail before any WordPress write when a selected background has no usable final cover. */
function cdca_preview_assets_preflight($store,int $id,array $saved): void {
 if(!cdca_images_v4($saved)){return;}
 try{cdca_images_service($store)->selected($id,(int)$saved['version'],$saved['document_hash']);}
 catch(CDCA_C2_Error $e){if($e->getMessage()==='ILLUSTRATION_REQUIRED'){return;}throw $e;}
 if(cdca_cover_active()){
  try{cdca_cover_info($store,$id,(int)$saved['version'],$saved['document_hash']);}
  catch(RuntimeException $e){if(in_array($e->getMessage(),['COVER_REBUILD_REQUIRED','COVER_LINE_INVALID','COVER_LINE_REQUIRES_EDIT','COVER_LAYOUT_REQUIRES_EDIT','COVER_PANEL_TEXT_TOO_LONG','COVER_GLASS_FACTS_REQUIRED'],true)){throw new CDCA_Error('preview_cover_pending');}throw $e;}
 }
}
function cdca_preview_error_message(Throwable $e): string {
 $code=$e->getMessage();
 if(in_array($code,['preview_cover_pending','COVER_REBUILD_REQUIRED','COVER_LINE_INVALID','COVER_LINE_REQUIRES_EDIT','COVER_LAYOUT_REQUIRES_EDIT','COVER_PANEL_TEXT_TOO_LONG','COVER_GLASS_FACTS_REQUIRED'],true)){return 'Сначала завершите обложку текущей версии в блоке Editorial cover: проверьте строку What happened и соберите обложку. Затем повторите Preview as WordPress draft. Утверждение обложки и статьи выполняется отдельно.';}
 if(in_array($code,['ILLUSTRATION_NOT_READY','INPUT_CHANGED','DRAFT_NOT_READY','preview_stale_version'],true)){return 'Обновите Content Queue и откройте последнюю версию. Выберите иллюстрацию именно для этой версии и повторите предпросмотр.';}
 if($code==='preview_nonce'){return 'Обновите Content Queue и повторите предпросмотр: срок действия формы истёк.';}
 if($code==='preview_forbidden'){return 'Предпросмотр доступен только вошедшему редактору или администратору.';}
 if($code==='preview_busy'){return 'Предпросмотр уже создаётся. Подождите несколько секунд и повторите.';}
 return 'Не удалось создать предпросмотр. Состояние статьи не изменено. Сообщите администратору номер задания для проверки журнала C2.';
}
function cdca_preview_error_log(Throwable $e,int $job,int $version): string {
 $known=['preview_cover_pending','COVER_REBUILD_REQUIRED','COVER_LINE_INVALID','COVER_LINE_REQUIRES_EDIT','COVER_LAYOUT_REQUIRES_EDIT','COVER_PANEL_TEXT_TOO_LONG','COVER_GLASS_FACTS_REQUIRED','ILLUSTRATION_NOT_READY','INPUT_CHANGED','DRAFT_NOT_READY','preview_stale_version','preview_nonce','preview_forbidden','preview_busy','preview_post_write','preview_post_integrity','preview_duplicate_links','preview_link_not_editable','preview_snapshot_missing'];
 $code=in_array($e->getMessage(),$known,true)?$e->getMessage():'UNEXPECTED_ERROR';
 return 'CyberDat C2 preview failed job='.max(0,$job).' version='.max(0,$version).' code='.$code;
}
function cdca_preview_create($id,$version,$nonce){
 cdca_need(cdca_stage()&&cdca_preview_can_edit(),'preview_forbidden');
 cdca_need(is_int($id)&&$id>0&&is_int($version)&&$version>0&&is_string($nonce)&&wp_verify_nonce($nonce,cdca_preview_nonce_action($id,$version)),'preview_nonce');
 $store=new CDCA_Store();$guard='cdca_preview_'.substr(hash('sha256',$store->p.':'.$id),0,32);$post_id=0;$category=0;
 cdca_need((int)$store->db->get_var($store->db->prepare('SELECT GET_LOCK(%s,0)',$guard))===1,'preview_busy');
 try{
  return $store->tx(function()use($id,$version,$store,&$post_id,&$category){
   $job=$store->read($id,true);cdca_need(!(int)$job['is_test']&&in_array($job['status'],['draft_ready','in_review','approved'],true),'preview_job_not_reviewable');
   $saved=$store->db->get_row($store->db->prepare("SELECT * FROM {$store->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1 FOR UPDATE",$id),ARRAY_A);
   cdca_need($saved&&!(int)$saved['is_mock']&&(int)$saved['version']===$version,'preview_stale_version');
   $document=json_decode($saved['document'],true);$quality=json_decode($saved['quality'],true);
   cdca_need(is_array($document)&&($quality['server_checks']['facts_valid']??null)===true,'preview_unverified_draft');
   cdca_need(class_exists('CDCA_C2_JSON',false)&&hash_equals($saved['document_hash'],CDCA_C2_JSON::hash(CDCA_C2_JSON::object($document))),'preview_document_changed');
   $snapshot=cdca_admin_version_snapshot($store,$id,$quality);cdca_need($snapshot!==null,'preview_snapshot_missing');cdca_preview_assets_preflight($store,$id,$saved);$category=cdca_preview_category($job['template']);
   $links=cdca_preview_linked($store,$id);cdca_need(count($links)<=1,'preview_duplicate_links');
   if($links){$post_id=(int)$links[0]['ID'];cdca_need(cdca_preview_owned($post_id)&&$links[0]['post_type']==='post'&&in_array($links[0]['post_status'],['draft','trash'],true)&&current_user_can('edit_post',$post_id),'preview_link_not_editable');}
   $data=['post_type'=>'post','post_status'=>'draft','post_title'=>cdca_preview_text(cdca_story_title($document,$snapshot)),'post_content'=>cdca_preview_content($document,$snapshot,['editor_approved'=>$job['status']==='approved']),'post_excerpt'=>cdca_preview_text(in_array($document['schema']??'',['cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8'],true)?cdca_story_title($document,$snapshot):($document['dek']??$document['summary'])),'post_category'=>[$category],'comment_status'=>'closed','ping_status'=>'closed','post_password'=>'',
    'meta_input'=>['_cdca_c2_preview'=>'1','_cdca_c2_job_id'=>(string)$id,'_cdca_c2_version'=>(string)$version,'_cdca_c2_document_hash'=>$saved['document_hash'],'_cdca_c2_document_schema'=>$document['schema']??'legacy']];
   if($post_id){$data['ID']=$post_id;}else{$data['post_author']=get_current_user_id();}
   $created=wp_insert_post(wp_slash($data),true);cdca_need(!is_wp_error($created)&&$created>0,'preview_post_write');$post_id=(int)$created;
   cdca_need(get_post_status($post_id)==='draft'&&cdca_preview_owned($post_id)&&get_post_meta($post_id,'_cdca_c2_job_id',true)===(string)$id&&get_post_meta($post_id,'_cdca_c2_version',true)===(string)$version,'preview_post_integrity');
   if(in_array($document['schema']??'',['cyberdat-content-document/4','cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8'],true)){cdca_images_featured($store,$id,$version,$saved['document_hash']);}
   $store->event($id,'c2_wp_preview_saved',$job['status'],$job['status'],'user:'.get_current_user_id());
   return ['post_id'=>$post_id,'job_id'=>$id,'version'=>$version,'status'=>'draft','url'=>get_preview_post_link($post_id)];
  });
 }catch(Throwable $error){if($post_id){clean_post_cache($post_id);}if($category){clean_term_cache($category,'category');}throw $error;}
 finally{$store->db->get_var($store->db->prepare('SELECT RELEASE_LOCK(%s)',$guard));}
}
/** Global fence for these marked preview posts, including direct WordPress publish/schedule attempts. */
function cdca_preview_draft_only($data,$postarr){
 $marked=(string)($postarr['meta_input']['_cdca_c2_preview']??'')==='1';$id=(int)($postarr['ID']??0);
 if($marked||($id&&cdca_preview_owned($id))){$data['post_type']='post';if(($data['post_status']??'')!=='trash'){$data['post_status']='draft';}}
 return $data;
}
function cdca_preview_reconcile($job_id,$store=null){
 $store=$store??new CDCA_Store();$status=$store->db->get_var($store->db->prepare("SELECT status FROM {$store->p}jobs WHERE id=%d",$job_id));
 if($status!==null&&$status!=='rejected'){return;}
 foreach(cdca_preview_linked($store,$job_id) as $post){
  $id=(int)$post['ID'];cdca_need(cdca_preview_owned($id)&&$post['post_type']==='post'&&in_array($post['post_status'],['draft','trash'],true),'preview_link_integrity');
  if($post['post_status']==='trash'){continue;}
  if(defined('EMPTY_TRASH_DAYS')&&EMPTY_TRASH_DAYS>0){$result=wp_trash_post($id);}
  else{update_post_meta($id,'_wp_trash_meta_status','draft');update_post_meta($id,'_wp_trash_meta_time',time());$result=wp_update_post(['ID'=>$id,'post_status'=>'trash'],true);}
  cdca_need($result&&!is_wp_error($result)&&get_post_status($id)==='trash','preview_trash_failed');
 }
}
function cdca_preview_guard(){
 $id=(int)(get_queried_object_id()?:get_query_var('p'));if(!$id||!cdca_preview_owned($id)){return;}
 nocache_headers();
 if(!cdca_preview_can_edit()){wp_die('Preview unavailable.','Preview',['response'=>404]);}
 $job_id=(int)get_post_meta($id,'_cdca_c2_job_id',true);$store=new CDCA_Store();$state=$store->db->get_var($store->db->prepare("SELECT status FROM {$store->p}jobs WHERE id=%d",$job_id));
 if($state===null||$state==='rejected'){cdca_preview_reconcile($job_id,$store);wp_die('Preview unavailable.','Preview',['response'=>404]);}
 if(get_post_status($id)!=='draft'||!in_array($state,['draft_ready','in_review','approved'],true)||!current_user_can('edit_post',$id)){wp_die('Preview unavailable.','Preview',['response'=>404]);}
}
function cdca_preview_controls($store,$id,$version){
 if(!cdca_preview_can_edit()||(int)$version['is_mock']){return;}$job=$store->read($id);if($job['template']==='ai_news'){return;} // its page is the one above, there is no second draft
 if(!in_array($job['status'],['draft_ready','in_review','approved'],true)||(int)$store->db->get_var($store->db->prepare("SELECT MAX(version) FROM {$store->p}versions WHERE job_id=%d",$id))!==(int)$version['version']){return;}
 echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_c2_preview"><input type="hidden" name="id" value="'.esc_attr($id).'"><input type="hidden" name="version" value="'.esc_attr($version['version']).'">';wp_nonce_field(cdca_preview_nonce_action($id,(int)$version['version']));echo '<button class="button">Preview as WordPress draft</button><p>Creates or refreshes one linked draft from this saved version. Does not publish.</p></form>';
 $links=cdca_preview_linked($store,$id);
 if(count($links)===1&&$links[0]['post_status']==='draft'&&cdca_preview_owned((int)$links[0]['ID'])&&(int)get_post_meta((int)$links[0]['ID'],'_cdca_c2_version',true)===(int)$version['version']){echo '<p><a target="_blank" rel="noopener noreferrer" href="'.esc_url(get_preview_post_link((int)$links[0]['ID'])).'">Открыть предпросмотр</a></p>';}
}
function cdca_preview_hooks(){
 cdca_images_hooks();
 add_action('after_setup_theme',static function(){if(function_exists('get_theme_file_path')){$module=get_theme_file_path('/inc/article-v3.php');if(is_file($module)){require_once $module;}}});
 add_filter('map_meta_cap','cdca_preview_meta_caps',10,4);
 add_filter('wp_insert_post_data','cdca_preview_draft_only',PHP_INT_MAX,2);
 add_action('template_redirect','cdca_preview_guard',0);
 add_action('admin_post_cdca_c2_preview',static function(){
  try{$v=wp_unslash($_POST);cdca_need(preg_match('/^[1-9]\d{0,9}$/D',$v['id']??'')&&preg_match('/^[1-9]\d{0,9}$/D',$v['version']??''),'preview_input');$result=cdca_preview_create((int)$v['id'],(int)$v['version'],$v['_wpnonce']??'');wp_safe_redirect(cdca_admin_job_url((int)$v['id']));exit;}
   catch(Throwable $e){error_log(cdca_preview_error_log($e,(int)($v['id']??0),(int)($v['version']??0)));wp_die(esc_html(cdca_preview_error_message($e)),'Content Queue',['response'=>409]);}
 });
}

/** Read a marked preview from its immutable saved version, never today's evidence or post body. */
function cdca_preview_article_data($post_id){
 if(function_exists('cdca_publication_article_data')&&($published=cdca_publication_article_data((int)$post_id))!==null){return $published;}
 if(!cdca_stage()||!cdca_preview_can_edit()||!cdca_preview_owned($post_id)||get_post_status($post_id)!=='draft'||!current_user_can('edit_post',$post_id)){return null;}
 $job_id=(int)get_post_meta($post_id,'_cdca_c2_job_id',true);$version=(int)get_post_meta($post_id,'_cdca_c2_version',true);$store=new CDCA_Store();
 $job=$store->read($job_id);if(!in_array($job['status'],['draft_ready','in_review','approved'],true)){return null;}
 $row=$store->db->get_row($store->db->prepare("SELECT * FROM {$store->p}versions WHERE job_id=%d AND version=%d",$job_id,$version),ARRAY_A);if(!$row||$row['is_mock']){return null;}
 $doc=json_decode($row['document'],true);$quality=json_decode($row['quality'],true);if(!cdca_article_v3($doc)||($quality['server_checks']['facts_valid']??false)!==true||!hash_equals($row['document_hash'],CDCA_C2_JSON::hash(CDCA_C2_JSON::object($doc)))||!hash_equals($row['document_hash'],get_post_meta($post_id,'_cdca_c2_document_hash',true))){return null;}
 $snapshot=cdca_admin_version_snapshot($store,$job_id,$quality);return $snapshot?['document'=>$doc,'snapshot'=>$snapshot,'id'=>'post-'.$post_id,'hero'=>cdca_images_hero($store,$job_id,$row),'editor_approved'=>$job['status']==='approved']:null;
}
