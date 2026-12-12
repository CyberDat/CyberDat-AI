<?php
/** Editor-only image selection and private WordPress featured attachment bridge. */
defined('ABSPATH') || exit;
function cdca_images_service($store){
 if(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&isset($GLOBALS['cdca_test_images'])){return $GLOBALS['cdca_test_images'];}
 return CDCA_C2_Images::runtime($store);
}
function cdca_images_v4($row){$d=json_decode($row['document'],true);return ($d['schema']??'')==='cyberdat-content-document/4';}
function cdca_images_url($job,$version,$hash,$batch,$variant,$rendition='hero'){
 return add_query_arg(['action'=>'cdca_c2_image','job'=>$job,'version'=>$version,'hash'=>$hash,'batch'=>$batch,'variant'=>$variant,'rendition'=>$rendition,'_wpnonce'=>wp_create_nonce('cdca_image_'.$job.'_'.$version)],admin_url('admin-post.php'));
}
function cdca_images_hero($store,$job,$row){
 if(!cdca_images_v4($row)||!cdca_preview_can_edit()){return null;}
 try{$selected=cdca_images_service($store)->selected((int)$job,(int)$row['version'],$row['document_hash']);$s=$selected['selection'];return ['url'=>cdca_images_url($job,$row['version'],$row['document_hash'],$s['batch_id'],$s['variant_id']),'alt'=>$selected['variant']['alt'],'caption'=>'Illustration: AI-generated'];}
 catch(CDCA_C2_Error $e){return null;}
}
function cdca_images_controls($store,$job,$row){
 if(!cdca_images_v4($row)||!cdca_preview_can_edit()){return;}$version=(int)$row['version'];$hash=$row['document_hash'];$record=$store->read($job);
 if(!in_array($record['status'],['draft_ready','in_review'],true)||(int)$store->db->get_var($store->db->prepare("SELECT MAX(version) FROM {$store->p}versions WHERE job_id=%d",$job))!==$version){return;}
 echo '<section class="cdca-image-picker"><h3>Choose an illustration</h3><p>Approval requires a selected illustration for this draft version. Images remain private.</p>';
 try{$svc=cdca_images_service($store);$variants=$svc->variants((int)$job,$version,$hash);$current=null;try{$current=$svc->selected((int)$job,$version,$hash)['selection'];}catch(CDCA_C2_Error $e){if($e->getMessage()!=='ILLUSTRATION_REQUIRED'){throw $e;}}
 if(!$variants){echo '<p>No complete illustration batch received yet.</p></section>';return;}
 echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_c2_image_select"><input type="hidden" name="job" value="'.esc_attr($job).'"><input type="hidden" name="version" value="'.esc_attr($version).'"><input type="hidden" name="hash" value="'.esc_attr($hash).'">';wp_nonce_field('cdca_image_select_'.$job.'_'.$version);echo '<div class="cdca-image-variants">';
 foreach($variants as $i=>$v){$chosen=$current&&$current['batch_id']===$v['batch_id']&&$current['variant_id']===$v['variant_id'];echo '<label><img width="1600" height="900" loading="lazy" src="'.esc_url(cdca_images_url($job,$version,$hash,$v['batch_id'],$v['variant_id'])).'" alt="'.esc_attr($v['alt']).'"><span><input type="radio" required name="choice" value="'.esc_attr($v['batch_id'].'|'.$v['variant_id']).'"'.($chosen?' checked':'').'> Variant '.esc_html((string)($i+1)).' · '.esc_html($v['section_style']).'</span></label>';}
 echo '</div><button class="button">Use selected illustration</button><p>Illustration: AI-generated</p></form>';
 }catch(Throwable $e){echo '<p>Illustrations unavailable. Approval remains blocked.</p>';}
 echo '</section>';
}
function cdca_images_approval_guard($store,$job){
 $row=$store->db->get_row($store->db->prepare("SELECT * FROM {$store->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1 FOR UPDATE",$job),ARRAY_A);
 if(!$row||!cdca_images_v4($row)){return;}$quality=json_decode($row['quality'],true);cdca_need(($quality['server_checks']['facts_valid']??false)===true&&hash_equals($row['document_hash'],CDCA_C2_JSON::hash(CDCA_C2_JSON::object(json_decode($row['document'],true)))),'illustration_unverified_draft');
 $selected=cdca_images_service($store)->selected((int)$job,(int)$row['version'],$row['document_hash']);
 foreach(cdca_preview_linked($store,$job) as $post){$attachment=get_post_thumbnail_id((int)$post['ID']);$identity=hash('sha256',$job.':'.$row['version'].':'.$selected['selection']['batch_id'].':'.$selected['selection']['variant_id']);cdca_need($attachment&&get_post_meta($attachment,'_cdca_c2_image_identity',true)===$identity&&hash_equals($selected['batch']['receipts'][$selected['selection']['variant_id'].'-hero']['sanitized_sha256'],get_post_meta($attachment,'_cdca_c2_image_sha256',true)),'illustration_featured_missing');}
}
function cdca_images_featured($store,$job,$version,$hash){
 $row=$store->db->get_row($store->db->prepare("SELECT * FROM {$store->p}versions WHERE job_id=%d AND version=%d",$job,$version),ARRAY_A);if(!$row||!cdca_images_v4($row)){return;}
 try{$s=cdca_images_service($store)->selected((int)$job,(int)$version,$hash);}catch(CDCA_C2_Error $e){if($e->getMessage()==='ILLUSTRATION_REQUIRED'){return;}throw $e;}
 $links=cdca_preview_linked($store,$job);cdca_need(count($links)<=1,'preview_duplicate_links');if(!$links){return;}$post=(int)$links[0]['ID'];cdca_need(get_post_status($post)==='draft','preview_link_not_editable');$sel=$s['selection'];$receipt=$s['batch']['receipts'][$sel['variant_id'].'-hero'];$identity=hash('sha256',$job.':'.$version.':'.$sel['batch_id'].':'.$sel['variant_id']);
 $ids=get_posts(['post_type'=>'attachment','post_status'=>'private','numberposts'=>2,'fields'=>'ids','meta_key'=>'_cdca_c2_image_identity','meta_value'=>$identity]);cdca_need(count($ids)<=1,'preview_duplicate_links');$attachment=(int)($ids[0]??0);
 if(!$attachment){$attachment=wp_insert_attachment(['post_status'=>'private','post_parent'=>$post,'post_title'=>'AI-generated illustration','post_excerpt'=>'Illustration: AI-generated','post_content'=>'','post_mime_type'=>$receipt['mime'],'meta_input'=>['_cdca_c2_private_image'=>'1','_cdca_c2_image_identity'=>$identity,'_cdca_c2_image_job'=>(string)$job,'_cdca_c2_image_version'=>(string)$version,'_cdca_c2_image_hash'=>$hash,'_cdca_c2_image_batch'=>$sel['batch_id'],'_cdca_c2_image_variant'=>$sel['variant_id'],'_cdca_c2_image_sha256'=>$receipt['sanitized_sha256'],'_wp_attachment_image_alt'=>$s['variant']['alt']]],$s['hero_path'],$post,true);cdca_need(!is_wp_error($attachment)&&$attachment>0,'preview_post_write');
  wp_update_attachment_metadata($attachment,['width'=>1600,'height'=>900,'file'=>$s['hero_path'],'sizes'=>[]]);
 }
 $ok=set_post_thumbnail($post,$attachment);cdca_need($ok||get_post_thumbnail_id($post)===$attachment,'preview_post_write');
}
function cdca_images_authorize($job,$version,$nonce,$select=false){
 cdca_need(cdca_stage()&&cdca_preview_can_edit(),'preview_forbidden');cdca_need(is_int($job)&&$job>0&&is_int($version)&&$version>0&&is_string($nonce)&&wp_verify_nonce($nonce,($select?'cdca_image_select_':'cdca_image_').$job.'_'.$version),'preview_nonce');
}
function cdca_images_select_editor($job,$version,$hash,$batch,$variant,$nonce){
 cdca_images_authorize($job,$version,$nonce,true);$store=new CDCA_Store();$store->tx(function()use($store,$job,$version,$hash,$batch,$variant){$svc=cdca_images_service($store);$svc->target($job,$version,$hash);$r=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-illustration-selection/1','job_id'=>$job,'draft_version'=>$version,'batch_id'=>$batch,'variant_id'=>$variant,'document_sha256'=>$hash]);CDCA_C2_Schema::article31()->validate('illustration-selection.schema.json',$r);$svc->select($r);cdca_images_featured($store,$job,$version,$hash);$j=$store->read($job);$store->event($job,'c2_illustration_selected',$j['status'],$j['status'],'user:'.get_current_user_id());});
}
function cdca_images_hooks(){
 $privateGuard=static function($data,$postarr){$id=(int)($postarr['ID']??0);if(($postarr['meta_input']['_cdca_c2_private_image']??'')==='1'||($id&&get_post_meta($id,'_cdca_c2_private_image',true)==='1')){$data['post_type']='attachment';if(($data['post_status']??'')!=='trash'){$data['post_status']='private';}}return $data;};add_filter('wp_insert_attachment_data',$privateGuard,PHP_INT_MAX,2);add_filter('wp_insert_post_data',$privateGuard,PHP_INT_MAX,2);
 add_action('admin_post_cdca_c2_image_select',static function(){try{$v=wp_unslash($_POST);cdca_need(preg_match('/^[1-9][0-9]{0,9}$/D',$v['job']??'')&&preg_match('/^[1-9][0-9]{0,9}$/D',$v['version']??''),'preview_input');$choice=explode('|',$v['choice']??'');cdca_need(count($choice)===2,'preview_input');cdca_images_select_editor((int)$v['job'],(int)$v['version'],$v['hash']??'',$choice[0],$choice[1],$v['_wpnonce']??'');wp_safe_redirect(admin_url('admin.php?page=cyberdat-content'));exit;}catch(Throwable $e){wp_die('Illustration selection failed.','Content Queue',['response'=>409]);}});
 add_action('admin_post_cdca_c2_image',static function(){try{$v=wp_unslash($_GET);$job=(int)($v['job']??0);$version=(int)($v['version']??0);cdca_images_authorize($job,$version,$v['_wpnonce']??'');$store=new CDCA_Store();$file=$store->tx(fn()=>cdca_images_service($store)->editorFile($job,$version,$v['hash']??'',$v['batch']??'',$v['variant']??'',$v['rendition']??''));nocache_headers();header('Content-Type: '.$file['mime']);header('X-Content-Type-Options: nosniff');header('X-Robots-Tag: noindex, nofollow');header('Content-Security-Policy: default-src \'none\'');header('Content-Length: '.filesize($file['path']));readfile($file['path']);exit;}catch(Throwable $e){wp_die('Image unavailable.','Content Queue',['response'=>404]);}});
 add_filter('wp_get_attachment_url',static function($url,$id){if(get_post_meta($id,'_cdca_c2_private_image',true)!=='1'){return $url;}if(!cdca_preview_can_edit()){return '';}$job=(int)get_post_meta($id,'_cdca_c2_image_job',true);$version=(int)get_post_meta($id,'_cdca_c2_image_version',true);return cdca_images_url($job,$version,get_post_meta($id,'_cdca_c2_image_hash',true),get_post_meta($id,'_cdca_c2_image_batch',true),get_post_meta($id,'_cdca_c2_image_variant',true));},10,2);
 add_filter('map_meta_cap',static function($caps,$cap,$user,$args){if(in_array($cap,['read_post','edit_post','delete_post'],true)&&isset($args[0])&&get_post_meta((int)$args[0],'_cdca_c2_private_image',true)==='1'&&(!user_can($user,'edit_posts')||!user_can($user,'edit_others_posts'))){return ['do_not_allow'];}return $caps;},10,4);
 add_action('template_redirect',static function(){if(is_attachment()&&get_post_meta(get_queried_object_id(),'_cdca_c2_private_image',true)==='1'){wp_die('Image unavailable.','Image',['response'=>404]);}},0);
 add_filter('rest_pre_dispatch',static function($result,$server,$request){if(preg_match('~^/wp/v2/media/([0-9]+)(?:/|$)~',$request->get_route(),$m)&&get_post_meta((int)$m[1],'_cdca_c2_private_image',true)==='1'&&!cdca_preview_can_edit()){return new WP_Error('rest_not_found','Not found.',['status'=>404]);}return $result;},9,3);
}
