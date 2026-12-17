<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

/** Owner-only retry budget reset. Immutable inputs, versions and attempt history are untouched. */
final class CDCA_C2_Admin_Retry {
    public static function eligible(CDCA_Store $s,array $job): bool {
        if(!class_exists('CDCA_C2_Store',false)||(int)$job['is_test']!==0||!in_array($job['status'],['queued','system_error'],true)||(int)$job['lease_until']!==0||$job['lease_hash']!==''||$job['worker_id']!==''){return false;}
        $m=$s->db->get_row($s->db->prepare("SELECT blocked,lease_id,snapshot_revision,parent_revision FROM {$s->p}c2_jobs WHERE job_id=%d",$job['id']),ARRAY_A);
        cdca_need(!$s->db->last_error,'content_database');
        if(!$m||$m['lease_id']!==''||(int)$m['parent_revision']!==(int)$job['revision']){return false;}
        $blocked=$m['blocked'];$error=$job['last_error'];
        $lease=$job['status']==='queued'&&in_array($error,['LEASE_EXPIRED','c2_needs_human_review'],true)&&in_array($blocked,['','LEASE_EXPIRED'],true)&&($error==='LEASE_EXPIRED'||$blocked==='LEASE_EXPIRED');
        $system=$error==='system_error'&&($blocked===''||$blocked==='system_error'||str_starts_with($blocked,'SYSTEM_ERROR:'));
        if(!$lease&&!$system){return false;}
        $last=$s->db->get_row($s->db->prepare("SELECT outcome,closed FROM {$s->p}c2_attempts WHERE job_id=%d AND snapshot_revision=%d ORDER BY attempt DESC LIMIT 1",$job['id'],$m['snapshot_revision']),ARRAY_A);
        cdca_need(!$s->db->last_error,'content_database');
        if(!$last||(int)$last['closed']===0||$last['outcome']!==($lease?'LEASE_EXPIRED':'system_error')){return false;}
        $open=$s->db->get_var($s->db->prepare("SELECT COUNT(*) FROM {$s->p}c2_attempts WHERE job_id=%d AND closed=0",$job['id']));
        cdca_need(!$s->db->last_error,'content_database');return (int)$open===0;
    }

    public static function reset(CDCA_Store $s,int $id,int $revision,string $reason): void {
        cdca_need(cdca_stage()&&current_user_can('manage_options'),'content_forbidden');
        cdca_need(preg_match('//u',$reason)===1,'retry_reason');
        $reason=preg_replace('/^\s+|\s+$/u','',$reason);
        cdca_need($reason!==''&&mb_strlen($reason,'UTF-8')<=500&&!preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/u',$reason),'retry_reason');
        $s->tx(function()use($s,$id,$revision,$reason){
            $job=$s->read($id,true);
            cdca_need((int)$job['revision']===$revision,'stale_review');
            cdca_need(self::eligible($s,$job),'retry_not_available');
            $m=$s->db->get_row($s->db->prepare("SELECT m.snapshot_revision,s.input_json,s.input_hash FROM {$s->p}c2_jobs m JOIN {$s->p}c2_snapshots s ON s.job_id=m.job_id AND s.revision=m.snapshot_revision WHERE m.job_id=%d",$id),ARRAY_A);
            cdca_need(!$s->db->last_error&&$m,'content_database');
            $input=CDCA_C2_JSON::decode($m['input_json']);
            cdca_need(hash_equals($m['input_hash'],CDCA_C2_JSON::hash($input)),'retry_snapshot_changed');
            $actor='user:'.get_current_user_id();$next=$revision+1;
            $s->write($id,['status'=>'queued','attempts'=>0,'last_error'=>'','next_attempt'=>$s->now(),'revision'=>$next,'updated'=>$s->now()]);
            cdca_need($s->db->update($s->p.'c2_jobs',['parent_revision'=>$next,'blocked'=>''],['job_id'=>$id])!==false,'content_database');
            $s->event($id,'c2_attempt_counter_reset',$job['status'],'queued',$actor);$event=(int)$s->db->insert_id;
            // Existing permanent receipts provide an atomic audit payload, without a schema migration.
            $ack=['event_id'=>$event,'actor'=>$actor,'reason'=>$reason,'previous_attempts'=>(int)$job['attempts'],'previous_error'=>$job['last_error'],'previous_revision'=>$revision,'revision'=>$next,'snapshot_revision'=>(int)$m['snapshot_revision'],'input_sha256'=>$m['input_hash']];
            cdca_need($s->db->insert($s->p.'c2_receipts',['receipt_key'=>hash('sha256','admin-retry:'.$id.':'.$revision),'worker_id'=>'admin:'.get_current_user_id(),'operation'=>'admin_retry','job_id'=>$id,'body_hash'=>hash('sha256',$reason),'ack'=>CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($ack)),'created'=>$s->now(),'expires_at'=>null])!==false,'content_database');
        });
    }
}

function cdca_retry_nonce(int $job,int $revision): string {return 'cdca_retry_'.$job.'_'.$revision;}

function cdca_retry_admin_submit(array $v,?CDCA_Store $store=null): int {
    cdca_need(cdca_stage()&&current_user_can('manage_options'),'content_forbidden');
    cdca_need(($_SERVER['REQUEST_METHOD']??'')==='POST','content_method');
    foreach(['id','revision'] as $name){cdca_need(is_string($v[$name]??null)&&preg_match('/^[1-9]\d{0,9}$/D',$v[$name]),'review_input');}
    $id=(int)$v['id'];$revision=(int)$v['revision'];
    cdca_need(is_string($v['_wpnonce']??null)&&wp_verify_nonce($v['_wpnonce'],cdca_retry_nonce($id,$revision)),'content_nonce');
    cdca_need(is_string($v['reason']??null),'retry_reason');
    CDCA_C2_Admin_Retry::reset($store??new CDCA_Store(),$id,$revision,$v['reason']);return $id;
}

function cdca_retry_admin_hooks(): void {
    add_action('admin_post_cdca_c2_retry',static function(){
        try{$id=cdca_retry_admin_submit(wp_unslash($_POST));wp_safe_redirect(cdca_admin_job_url($id));exit;}
        catch(Throwable $e){wp_die(esc_html($e instanceof CDCA_Error?$e->getMessage():'Retry operation failed.'),'Content Queue',['response'=>409]);}
    });
}

function cdca_retry_admin_form(CDCA_Store $store,array $job): void {
    if(!current_user_can('manage_options')||!CDCA_C2_Admin_Retry::eligible($store,$job)){return;}
    $id=(int)$job['id'];$revision=(int)$job['revision'];
    echo '<form class="cdca-retry-form" method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_c2_retry"><input type="hidden" name="id" value="'.esc_attr($id).'"><input type="hidden" name="revision" value="'.esc_attr($revision).'">';
    wp_nonce_field(cdca_retry_nonce($id,$revision));
    echo '<p><label>Причина повторного запуска (обязательно)<textarea name="reason" required maxlength="500" rows="3" style="display:block;width:100%;max-width:40rem"></textarea></label></p><button class="button">Вернуть в очередь со сбросом попыток</button><p class="description">Только технический сбой. Сохранённые версии, снимок и история останутся. Счётчик станет 0; режим очереди не изменится. При работающей очереди worker сможет взять задание.</p></form>';
}

function cdca_retry_admin_history(CDCA_Store $s,int $job): void {
    if(!class_exists('CDCA_C2_Store',false)){return;}
    $rows=$s->db->get_results($s->db->prepare("SELECT ack,created FROM {$s->p}c2_receipts WHERE job_id=%d AND operation='admin_retry' ORDER BY created DESC LIMIT 20",$job),ARRAY_A);
    cdca_need(!$s->db->last_error,'content_database');
    if(!$rows){return;}echo '<p>Причины сброса попыток:</p><ul>';
    foreach($rows as $row){$v=json_decode($row['ack'],true);if(!is_array($v)||!is_string($v['reason']??null)){continue;}echo '<li style="white-space:pre-wrap">'.esc_html(gmdate('c',(int)$row['created']).' · '.($v['actor']??'').' · '.($v['previous_attempts']??'').' → 0 · '.$v['reason']).'</li>';}
    echo '</ul>';
}
