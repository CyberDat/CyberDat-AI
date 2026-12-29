<?php
declare(strict_types=1);
defined('ABSPATH') || exit;require_once __DIR__.'/identity-admin.php';
function cdca_auto_runtime(): CDCA_C2_Auto_Import {
 CDCA_C2_Auto_Error::need(cdca_stage()&&current_user_can('manage_options'),'EDITOR_FORBIDDEN');
 // Admin metadata never reads the worker lease secret; the admin FPM pool deliberately cannot.
 return new CDCA_C2_Auto_Import(new CDCA_Store());
}
function cdca_auto_audit_card(CDCA_Store $s,int $id): void {
 $table=$s->p.'c2_imports';if($s->db->get_var($s->db->prepare('SHOW TABLES LIKE %s',$s->db->esc_like($table)))!==$table){return;}
 $row=$s->db->get_row($s->db->prepare("SELECT assessment FROM {$table} WHERE job_id=%d",$id),ARRAY_A);if(!$row){return;}$a=json_decode($row['assessment'],true);$job=$s->read($id);$private=json_decode($job['brief'],true);$manifest=$private['c2_scope_audit']['manifest']??[];
 echo '<aside class="cdca-auto-admission"><h3>Automatic article admission</h3><p>'.esc_html('Blueprint: '.($a['blueprint_reason']??'unknown').' · policy: '.($a['policy']??'unknown').' · assessment: automatic').'</p><ul>';
 foreach($a['sources']??[] as $source){echo '<li>'.esc_html($source['source_id'].' · '.($source['organization']??'unknown organization').' · '.($source['report_id']??'unknown report').' · '.($source['counted']?'Independent original report':implode(', ',$source['reasons']))).'</li>';}
 echo '</ul><details><summary>Admission audit</summary><pre style="white-space:pre-wrap">'.esc_html(json_encode(['assessment'=>$a,'blueprint_support'=>$manifest['blueprint_support']??null,'proofs'=>$manifest['proofs']??[],'scope_sha256'=>$manifest?CDCA_C2_JSON::hash(CDCA_C2_JSON::object($manifest)):null,'selected'=>$manifest['selected']??[],'excluded'=>$manifest['automatic_exclusions']??[]],JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE)).'</pre></details><p>Automatic admission does not approve the article. Owner review, fact checks and cover approval remain required.</p></aside>';
}
function cdca_auto_page($runtime=null): void {
 cdca_need(cdca_stage()&&current_user_can('manage_options'),'content_forbidden');$auto = $runtime instanceof CDCA_C2_Auto_Import ? $runtime : cdca_auto_runtime();$c=$auto->control();
 echo '<div class="wrap"><h1>Content C2 auto-import</h1><p>Creates private news_story assignments. Existing 2.4 jobs remain supported; identity/bulletin jobs negotiate 2.5. Research collection remains separate. Publication requires owner approval; queue mode and publication settings are independent.</p><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_auto_settings"><input type="hidden" name="revision" value="'.esc_attr($c['revision']).'">';wp_nonce_field('cdca_auto_settings');
 echo '<p><label><input type="checkbox" name="enabled" value="1"'.((int)$c['enabled']?' checked':'').'> Enable automatic import (currently '.((int)$c['enabled']?'ON':'OFF').')</label></p><p><label>Daily maximum <input type="number" name="daily_limit" min="1" max="6" required value="'.esc_attr($c['daily_limit']).'"></label> Europe/Berlin; up to 6 new assignments.</p><p><label>Morning summary <input type="time" required name="summary_time" value="'.esc_attr($c['summary_time']).'"></label> Europe/Berlin</p><p><button class="button button-primary">Save settings</button></p></form><h2>Recent assessment audit</h2>';
 $rows=$auto->s->db->get_results("SELECT research_item,decision,code,detail,actor,created FROM {$auto->s->p}c2_import_audit ORDER BY id DESC LIMIT 50",ARRAY_A);
 require_once dirname(__DIR__).'/bulletin-reason.php';
 foreach($rows as $row){
  // Which bulletins were asked for, in plain words.
  if($row['code']==='BULLETIN_SOURCES'){$asked=json_decode((string)$row['detail'],true)['sources']??[];echo '<details><summary>'.esc_html(gmdate('Y-m-d H:i:s\Z',(int)$row['created']).' · Research #'.$row['research_item'].' · бюллетени').'</summary><ul lang="ru">';foreach(is_array($asked)?$asked:[] as $line){$u=(string)($line['from']??$line['url']??'');echo '<li><a href="'.esc_url($u).'" target="_blank" rel="noopener noreferrer">'.esc_html($u).'</a>: '.esc_html(($line['result']??'')==='READ'?'Прочитано.':cdca_bulletin_reason($line)).'</li>';}echo $asked?'</ul></details>':'<li>'.esc_html(cdca_bulletin_reason(['result'=>'NO_LINK'])).'</li></ul></details>';continue;}
  echo '<details><summary>'.esc_html(gmdate('Y-m-d H:i:s\Z',(int)$row['created']).' · Research #'.$row['research_item'].' · '.$row['decision'].' · '.$row['code']).'</summary><pre style="white-space:pre-wrap">'.esc_html($row['detail']).'</pre></details>';}
 cdca_identity_panel($auto->s);echo '</div>';
}
function cdca_auto_hooks(): void {cdca_identity_hooks();
 add_action('admin_menu',static function(){if(cdca_stage()){add_submenu_page('cyberdat-research','C2 auto-import','C2 auto-import','manage_options','cyberdat-c2-auto-import','cdca_auto_page');}},21);
 add_action('admin_post_cdca_auto_settings',static function(){try{cdca_need(cdca_stage()&&current_user_can('manage_options')&&wp_verify_nonce($_POST['_wpnonce']??'','cdca_auto_settings'),'content_forbidden');$v=wp_unslash($_POST);cdca_auto_runtime()->configure(($v['enabled']??'')==='1',(int)($v['daily_limit']??0),$v['summary_time']??'',(int)($v['revision']??0),'user:'.get_current_user_id());wp_safe_redirect(admin_url('admin.php?page=cyberdat-c2-auto-import'));exit;}catch(Throwable $e){wp_die('Auto-import settings refused.','C2 auto-import',['response'=>409]);}});
}
