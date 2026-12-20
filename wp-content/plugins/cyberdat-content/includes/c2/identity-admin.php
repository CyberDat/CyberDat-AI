<?php
defined('ABSPATH')||exit;
function cdca_identity_panel(CDCA_Store $s):void {
 $registry=new CDCA_C2_Identity_Registry($s);echo '<h2>Automatic product aliases</h2><p>Identity is bound to the target CVE and authoritative KEV/CPE/bulletin evidence. Popular products are used only for the CVSS admission rule. Only disputed identities need an owner decision.</p>';
 $exists=$s->db->get_var($s->db->prepare('SHOW TABLES LIKE %s',$s->db->esc_like($s->p.'identity_cases')));if($exists!==$s->p.'identity_cases'){echo '<p>Identity metadata is not installed.</p>';return;}
 foreach($registry->approved() as $row){echo '<details><summary>'.esc_html($row['vendor'].' · '.$row['product'].' · '.$row['status'].' · revision '.$row['revision']).'</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'.esc_html($row['data']).'</pre></details>';}
 $cases=$s->db->get_results("SELECT * FROM {$s->p}identity_cases WHERE status='needs_owner_review' ORDER BY updated DESC LIMIT 50",ARRAY_A);
 echo '<h3>Disputed identities</h3>';
 foreach($cases as $row){$data=json_decode($row['data'],true);echo '<details><summary>'.esc_html($row['cve'].' · '.$data['code']).'</summary><pre style="white-space:pre-wrap">'.esc_html($row['data']).'</pre>';
  if(in_array($data['code'],['PRODUCT_IDENTITY_CONFLICT','MULTIPLE_PRODUCTS'],true)){echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_identity_review"><input type="hidden" name="cve" value="'.esc_attr($row['cve']).'"><input type="hidden" name="revision" value="'.esc_attr($row['revision']).'">';wp_nonce_field('cdca_identity_'.$row['cve']);echo '<select name="selected_identity_sha256" required><option value="">— Keep as card / select a proven product —</option>';foreach($data['candidates'] as $candidate){echo '<option value="'.esc_attr($candidate['identity_sha256']).'">'.esc_html($candidate['vendor'].' · '.$candidate['product']).'</option>';}echo '</select><p><label>Reason (required) <textarea name="reason" minlength="10" maxlength="500" required></textarea></label></p><button class="button">Resolve this identity</button></form>';}
  echo '</details>';
 }
}
function cdca_identity_hooks():void {
 add_action('admin_post_cdca_identity_review',static function(){try{$v=wp_unslash($_POST);$cve=$v['cve']??'';cdca_need(cdca_stage()&&current_user_can('manage_options')&&is_string($cve)&&preg_match('/^CVE-[0-9]{4}-[0-9]{4,}$/D',$cve)&&wp_verify_nonce($v['_wpnonce']??'','cdca_identity_'.$cve),'content_forbidden');$auto=cdca_auto_runtime();(new CDCA_C2_Identity_Registry($auto->s))->review($cve,(int)($v['revision']??0),$v['selected_identity_sha256']??'',$v['reason']??'',get_current_user_id());wp_safe_redirect(admin_url('admin.php?page=cyberdat-c2-auto-import'));exit;}catch(Throwable $e){wp_die('Identity resolution refused; current evidence and revision must match.','C2 identity',['response'=>409]);}});
}
