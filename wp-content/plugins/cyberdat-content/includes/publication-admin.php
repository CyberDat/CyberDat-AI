<?php
defined('ABSPATH') || exit;
function cdca_publication_authorize($nonce): void {
    cdca_need(cdca_stage() && current_user_can('manage_options') && current_user_can('publish_posts'), 'publication_forbidden');
    cdca_need(is_string($nonce) && wp_verify_nonce($nonce,'cdca_publication'), 'publication_nonce');
}
function cdca_publication_operation(array $v): void {
    cdca_publication_authorize($v['_wpnonce']??'');
    $svc=new CDCA_Publications(new CDCA_Store());
    if (($v['operation']??'')==='settings') {
        $slots=CDCA_Publication_Policy::slots(preg_split('/[\s,]+/',trim($v['slots']??''),-1,PREG_SPLIT_NO_EMPTY));
        $enable=($v['enabled']??'')==='1';
        cdca_need(!$enable || ($v['confirm_enable']??'')==='1', 'publication_confirmation');
        $svc->lock(function() use ($slots,$enable) {
            update_option('cdca_publication_slots',$slots,false);
            update_option('cdca_publication_enabled',$enable,false);
        });
        return;
    }
    cdca_need(preg_match('/^[1-9][0-9]{0,9}$/D',(string)($v['job']??'')) && preg_match('/^[1-9][0-9]{0,9}$/D',(string)($v['revision']??'')), 'publication_input');
    $job=(int)$v['job'];$revision=(int)$v['revision'];
    switch ($v['operation']??'') {
        case 'move':
            cdca_need(preg_match('/^[1-9][0-9]{0,10}$/D',(string)($v['slot']??'')), 'publication_input');
            $svc->move($job,$revision,(int)$v['slot']);break;
        case 'cancel': $svc->cancel($job,$revision);break;
        case 'now':
            cdca_need(($v['confirm_now']??'')==='1', 'publication_confirmation');
            $svc->publish($job,$revision,true);break;
        default: throw new CDCA_Error('publication_input');
    }
}
function cdca_publication_form_start(array $row, string $op): void {
    echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'" class="cdca-publication-action"><input type="hidden" name="action" value="cdca_publication"><input type="hidden" name="operation" value="'.esc_attr($op).'"><input type="hidden" name="job" value="'.esc_attr($row['job_id']).'"><input type="hidden" name="revision" value="'.esc_attr($row['revision']).'">';
    wp_nonce_field('cdca_publication');
}
function cdca_publication_schedule(array $rows, array $available): void {
    $history=array_values(array_filter($rows,static fn($r)=>!in_array($r['status'],['scheduled','error'],true)));
    $rows=array_values(array_filter($rows,static fn($r)=>in_array($r['status'],['scheduled','error'],true)));
    echo '<div class="cdca-publication-calendar">';
    foreach ($rows as $row) {
        try { $p=(new CDCA_Publications(new CDCA_Store()))->payload($row);$title=($p['document']['headline']??$p['document']['hook']??$p['document']['headline_hook']); }
        catch (Throwable $e) { $p=null;$title='Stored article unavailable'; }
        echo '<article class="cdca-publication-card" draggable="'.($row['status']==='scheduled'?'true':'false').'" data-job="'.esc_attr($row['job_id']).'"><h2>'.esc_html($title).'</h2><p>#'.esc_html($row['job_id']).' · '.esc_html($row['status']).' · <strong>'.esc_html(CDCA_Publication_Policy::label((int)$row['scheduled_at'])).'</strong></p>';
        if (!empty($p['staging_test_only'])) { echo '<p role="note"><strong>STAGING TEST · Release blocked</strong><br>Do not migrate to production. Reservation retained until the owner removes it.</p>'; }
        if ($row['last_error']) { echo '<p role="alert">'.esc_html($row['last_error']).' — publication stopped; review required.</p>'; }
        if ($row['status']==='scheduled') {
            cdca_publication_form_start($row,'move');
            echo '<label>Move to a free slot<select name="slot" required aria-label="Move article '.esc_attr($row['job_id']).'">';
            foreach ($available as $stamp) { echo '<option value="'.esc_attr($stamp).'">'.esc_html(CDCA_Publication_Policy::label($stamp)).'</option>'; }
            echo '</select></label><button class="button">Move</button></form>';
            if ($p && empty($p['staging_test_only']) && CDCA_Publication_Policy::urgent($p['document'],$p['snapshot'])) {
                cdca_publication_form_start($row,'now');
                echo '<label><input type="checkbox" name="confirm_now" value="1" required> I confirm immediate publication of this urgent article</label><button class="button">Publish now</button></form>';
            }
        }
        if (in_array($row['status'],['scheduled','error'],true)) {
            cdca_publication_form_start($row,'cancel');
            echo '<button class="button">Remove from publication · return to review</button></form>';
        }
        if ($row['status']==='published' && $row['post_id']) { echo '<a href="'.esc_url(get_permalink((int)$row['post_id'])).'">Open article</a>'; }
        echo '</article>';
    }
    if (!$rows) { echo '<p>No approved articles reserved.</p>'; }
    echo '</div><h2>Free slots · Europe/Berlin</h2><p>Drag an article onto a slot, or use its Move control. All actions require an owner session.</p><div class="cdca-publication-free">';
    foreach (array_slice($available,0,10) as $stamp) { echo '<button type="button" class="cdca-publication-drop button" data-slot="'.esc_attr($stamp).'">'.esc_html(CDCA_Publication_Policy::label($stamp)).'</button>'; }
    echo '</div><p class="cdca-publication-feedback" role="status" aria-live="polite"></p>';
    if ($history) {
        echo '<details><summary>Publication history ('.count($history).')</summary><ul>';
        foreach ($history as $past) {
            echo '<li>#'.esc_html($past['job_id']).' · '.esc_html($past['status']).' · '.esc_html(CDCA_Publication_Policy::label((int)$past['scheduled_at']));
            if ($past['status']==='published' && $past['post_id']) { echo ' · <a href="'.esc_url(get_permalink((int)$past['post_id'])).'">Open article</a>'; }
            echo '</li>';
        }
        echo '</ul></details>';
    }
}
function cdca_publication_page(): void {
    cdca_need(cdca_stage() && current_user_can('manage_options') && current_user_can('publish_posts'), 'publication_forbidden');
    $svc=new CDCA_Publications(new CDCA_Store());
    $total=(int)$svc->store->db->get_var('SELECT COUNT(*) FROM '.$svc->table());
    $pages=max(1,(int)ceil($total/50));$page=min($pages,max(1,(int)($_GET['publication_page']??1)));
    $rows=$svc->store->db->get_results($svc->store->db->prepare('SELECT * FROM '.$svc->table()." ORDER BY CASE status WHEN 'scheduled' THEN 0 WHEN 'error' THEN 1 ELSE 2 END,scheduled_at,job_id LIMIT 50 OFFSET %d",($page-1)*50),ARRAY_A);
    echo '<div class="wrap cdca-publications"><h1>Publication schedule</h1><p>Europe/Berlin · One article per slot. Only owner-approved versions can be published. Worker and PC are not used by the publication timer.</p><p>Automatic publication: <strong>'.(CDCA_Publications::enabled()?'enabled':'disabled').'</strong>.</p>';
    if ($svc->store->db->last_error) { echo '<p>Publication migration must be installed before enabling this feature.</p></div>';return; }
    $occupied=$svc->occupied();
    $available=array_values(array_diff(CDCA_Publication_Policy::calendar($svc->store->now(),CDCA_Publications::slots(),14),$occupied));
    cdca_publication_schedule($rows,$available);
    if ($pages>1) {
        echo '<nav aria-label="Publication pages"><p>Page '.esc_html($page).' of '.esc_html($pages).'</p>';
        foreach (['Previous'=>$page-1,'Next'=>$page+1] as $label=>$number) {
            if ($number>=1 && $number<=$pages) { echo '<a class="button" href="'.esc_url(add_query_arg(['page'=>'cyberdat-publications','publication_page'=>$number],admin_url('admin.php'))).'">'.esc_html($label).'</a> '; }
        }
        echo '</nav>';
    }
    echo '<details><summary>Slot settings</summary><form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_publication"><input type="hidden" name="operation" value="settings">';
    wp_nonce_field('cdca_publication');
    echo '<label>Daily slots (HH:MM, Europe/Berlin)<input name="slots" required value="'.esc_attr(implode(', ',CDCA_Publications::slots())).'"></label><p>Existing reservations retain their times. New approvals use the new slots.</p><label><input type="checkbox" name="enabled" value="1"'.(CDCA_Publications::enabled()?' checked':'').'> Enable autonomous publication of owner-approved articles</label><label><input type="checkbox" name="confirm_enable" value="1"> I confirm enabling publication after the pilot</label><button class="button">Save settings</button></form></details></div>';
}
function cdca_publication_admin_hooks(): void {
    add_action('admin_menu',static function() { add_submenu_page('cyberdat-research','Publication schedule','Publication schedule','manage_options','cyberdat-publications','cdca_publication_page'); },20);
    add_action('admin_post_cdca_publication',static function() {
        try { cdca_publication_operation(wp_unslash($_POST)); wp_safe_redirect(admin_url('admin.php?page=cyberdat-publications'));exit; }
        catch (Throwable $e) { wp_die(esc_html($e instanceof CDCA_Error?$e->getMessage():'Publication operation failed.'),'Publication schedule',['response'=>409]); }
    });
    add_action('admin_enqueue_scripts',static function() {
        if (!in_array($_GET['page']??'',['cyberdat-content','cyberdat-publications'],true)) { return; }
        wp_enqueue_style('cdca-publications',plugins_url('assets/publications.css',CDCA_DIR.'/cyberdat-content.php'),[], '1');
        wp_enqueue_script('cdca-publications',plugins_url('assets/publications.js',CDCA_DIR.'/cyberdat-content.php'),[], '1',true);
    });
}
