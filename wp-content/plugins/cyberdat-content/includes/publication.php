<?php
/** Owner-approved, version-pinned publication. No worker routes or automatic approvals. */
defined('ABSPATH') || exit;
require_once __DIR__.'/publication-policy.php';

final class CDCA_Publications {
    private static int $publishingPost = 0;
    /** A bounded owner CLI decision; never an option that a timer could observe. */
    private static ?array $slotTest = null;
    public static function slotTestActive(CDCA_Store $store, int $job): bool {
        return self::$slotTest !== null && self::$slotTest['prefix']===$store->p && self::$slotTest['job']===$job;
    }
    public function approveForSlotTest(int $job, int $revision, int $version, string $hash, string $actor): array {
        cdca_need(cdca_stage() && defined('WP_CLI') && WP_CLI && PHP_SAPI==='cli' && !self::enabled() && self::$slotTest===null && current_user_can('manage_options') && current_user_can('publish_posts') && $actor==='user:'.get_current_user_id(), 'publication_slot_test_forbidden');
        return $this->lock(function() use ($job,$revision,$version,$hash,$actor) {
            self::$slotTest=['prefix'=>$this->store->p,'job'=>$job,'version'=>$version,'hash'=>$hash];
            try { return $this->store->transition($job,'approved',$revision,$actor); }
            finally { self::$slotTest=null; }
        });
    }
    public function __construct(public readonly CDCA_Store $store) {}
    public static function enabled(): bool { return in_array(get_option('cdca_publication_enabled', false), [true,1,'1'], true); }
    public static function slots(): array { return CDCA_Publication_Policy::slots(get_option('cdca_publication_slots', CDCA_Publication_Policy::DEFAULT_SLOTS)); }
    /** The one post that this server call is making public right now. */
    public static function publishing(int $post): bool { return $post>0 && self::$publishingPost===$post; }
    public static function schema(string $p, string $charset): string {
        return "CREATE TABLE {$p}publications (
job_id bigint(20) unsigned NOT NULL,
version int(10) unsigned NOT NULL,
document_hash char(64) NOT NULL,
payload longtext NOT NULL,
payload_hash char(64) NOT NULL,
status varchar(16) NOT NULL,
slot_utc bigint(20) unsigned DEFAULT NULL,
scheduled_at bigint(20) unsigned NOT NULL,
approved_by bigint(20) unsigned NOT NULL,
approved_at bigint(20) unsigned NOT NULL,
post_id bigint(20) unsigned NOT NULL DEFAULT 0,
revision int(10) unsigned NOT NULL DEFAULT 1,
last_error varchar(64) NOT NULL DEFAULT '',
published_at bigint(20) unsigned NOT NULL DEFAULT 0,
PRIMARY KEY  (job_id),
UNIQUE KEY slot_utc (slot_utc),
KEY due (status,scheduled_at)
) ENGINE=InnoDB $charset;";
    }
    public static function install(): void {
        cdca_need(cdca_stage() && current_user_can('manage_options'), 'publication_forbidden');
        global $wpdb;
        require_once ABSPATH.'wp-admin/includes/upgrade.php';
        dbDelta(self::schema((new CDCA_Store())->p, $wpdb->get_charset_collate()));
    }
    public function table(): string { return $this->store->p.'publications'; }
    /** $wait: seconds the owner's press waits for the timer or for the press before it. */
    public function lock(callable $fn, int $wait = 0): mixed {
        $db = $this->store->db;
        $key = 'cdca_publish_'.substr(hash('sha256', $this->store->p), 0, 32);
        cdca_need((int)$db->get_var($db->prepare('SELECT GET_LOCK(%s,%d)', $key, $wait)) === 1, 'publication_busy');
        try { return $fn(); } finally { $db->get_var($db->prepare('SELECT RELEASE_LOCK(%s)', $key)); }
    }
    public function read(int $job, bool $lock = false): ?array {
        $db = $this->store->db;
        $row = $db->get_row($db->prepare('SELECT * FROM '.$this->table().' WHERE job_id=%d'.($lock?' FOR UPDATE':''), $job), ARRAY_A);
        cdca_need(!$db->last_error, 'publication_database');
        return $row;
    }
    private function update(int $job, array $data): void {
        cdca_need($this->store->db->update($this->table(), $data, ['job_id'=>$job]) !== false, 'publication_database');
    }
    public function occupied(): array {
        return array_map('intval', $this->store->db->get_col('SELECT slot_utc FROM '.$this->table().' WHERE slot_utc IS NOT NULL'));
    }
    public function payload(array $row): array {
        cdca_need(hash_equals($row['payload_hash'], hash('sha256', $row['payload'])), 'publication_integrity');
        $payload = json_decode($row['payload'], true, 64, JSON_THROW_ON_ERROR);
        cdca_need(hash_equals($row['document_hash'], CDCA_C2_JSON::hash(CDCA_C2_JSON::object($payload['document']))), 'publication_integrity');
        return $payload;
    }
    /** Called inside the existing human transition transaction. No nested START TRANSACTION. */
    public function approved(int $job, string $actor): void {
        cdca_need(self::enabled() || self::slotTestActive($this->store,$job), 'publication_owner_required');
        $this->reserve($job, $actor, ['draft_ready','in_review'], true);
    }
    /** Freezes exactly the approved version; $timed: with the next free slot, otherwise for a release in the same transaction. */
    private function reserve(int $job, string $actor, array $from, bool $timed): void {
        cdca_need(current_user_can('manage_options') && current_user_can('publish_posts') && $actor === 'user:'.get_current_user_id(), 'publication_owner_required');
        $s = $this->store; $j = $s->read($job, true);
        cdca_need(in_array($j['status'], $from, true) && !(int)$j['is_test'], 'publication_not_reviewable');
        $saved = $s->db->get_row($s->db->prepare("SELECT * FROM {$s->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1 FOR UPDATE", $job), ARRAY_A);
        cdca_need($saved && !(int)$saved['is_mock'], 'publication_real_draft_required');
        if (self::slotTestActive($s,$job)) { cdca_need((int)$saved['version']===self::$slotTest['version'] && hash_equals($saved['document_hash'],self::$slotTest['hash']), 'publication_version_changed'); }
        $doc = json_decode($saved['document'], true); $quality = json_decode($saved['quality'], true);
        cdca_need(cdca_article_v3($doc) && ($quality['server_checks']['facts_valid']??null) === true && hash_equals($saved['document_hash'], CDCA_C2_JSON::hash(CDCA_C2_JSON::object($doc))), 'publication_unverified');
        $snapshot = cdca_admin_version_snapshot($s, $job, $quality);
        cdca_need($snapshot !== null, 'publication_snapshot');
        $assets = cdca_publication_assets($s, $job, $saved);
        $old = $this->read($job, true);
        cdca_need(!$old || in_array($old['status'], ['cancelled','error'], true), 'publication_already_reserved');
        $stamp = $timed ? CDCA_Publication_Policy::next($s->now(), self::slots(), $this->occupied()) : $s->now();
        // Once a reservation is test-only, cancellation/reapproval cannot silently release it.
        $testOnly=self::slotTestActive($s,$job) || ($old && !empty($this->payload($old)['staging_test_only']));
        $payload = json_encode(['document'=>$doc,'snapshot'=>$snapshot,'assets'=>$assets,'category'=>$j['template']==='ai_news'?0:cdca_preview_category($j['template']),'staging_test_only'=>(bool)$testOnly], JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE);
        $data = ['job_id'=>$job,'version'=>(int)$saved['version'],'document_hash'=>$saved['document_hash'],'payload'=>$payload,'payload_hash'=>hash('sha256',$payload),'status'=>'scheduled','slot_utc'=>$timed?$stamp:null,'scheduled_at'=>$stamp,'approved_by'=>get_current_user_id(),'approved_at'=>$s->now(),'revision'=>1+(int)($old['revision']??0),'last_error'=>''];
        if ($old) { unset($data['job_id']); $this->update($job, $data); }
        else { cdca_need($s->db->insert($this->table(), $data) !== false, 'publication_slot_conflict'); }
        if ($timed) { $s->event($job, 'publication_scheduled', 'approved', 'approved', $actor); }
        if ($testOnly) { $s->event($job,'publication_staging_test','approved','approved',$actor); }
    }
    public function move(int $job, int $revision, int $slot): void {
        cdca_need(current_user_can('manage_options') && current_user_can('publish_posts'), 'publication_forbidden');
        $this->lock(fn()=>$this->store->tx(function() use ($job,$revision,$slot) {
            $row = $this->read($job,true);
            cdca_need($row && $row['status']==='scheduled' && (int)$row['revision']===$revision && (int)$row['scheduled_at']>$this->store->now(), 'publication_stale');
            cdca_need(in_array($slot, CDCA_Publication_Policy::calendar($this->store->now(), self::slots()), true), 'publication_slot_invalid');
            cdca_need($slot===(int)$row['slot_utc'] || !in_array($slot,$this->occupied(),true), 'publication_slot_conflict');
            $this->update($job,['slot_utc'=>$slot,'scheduled_at'=>$slot,'revision'=>$revision+1]);
            $this->store->event($job,'publication_moved','approved','approved','user:'.get_current_user_id());
        }));
    }
    /** Revokes the job's approval as well, so later reuse requires a fresh human decision. */
    public function cancel(int $job, int $revision): void {
        cdca_need(current_user_can('manage_options') && current_user_can('publish_posts'), 'publication_forbidden');
        $this->lock(fn()=>$this->store->tx(function() use ($job,$revision) {
            $row=$this->read($job,true); $j=$this->store->read($job,true);
            cdca_need($row && in_array($row['status'],['scheduled','error'],true) && (int)$row['revision']===$revision, 'publication_stale');
            $this->update($job,['status'=>'cancelled','slot_utc'=>null,'revision'=>$revision+1]);
            if ($j['status']==='approved') { $this->store->write($job,['status'=>'in_review','revision'=>(int)$j['revision']+1,'updated'=>$this->store->now()]); }
            $this->store->event($job,'publication_cancelled',$j['status'],'in_review','user:'.get_current_user_id());
        }));
    }
    public function revoke(int $job): void {
        $row=$this->read($job,true);
        if ($row && in_array($row['status'],['scheduled','error'],true)) {
            $this->update($job,['status'=>'cancelled','slot_utc'=>null,'revision'=>(int)$row['revision']+1]);
        }
    }
    public function publish(int $job, ?int $revision = null, bool $now = false): int {
        cdca_need($now ? current_user_can('manage_options') && current_user_can('publish_posts') : PHP_SAPI==='cli' && defined('WP_CLI') && WP_CLI, 'publication_forbidden');
        $touchedPost=0;
        try { return $this->lock(fn()=>$this->store->tx(function() use ($job,$revision,$now,&$touchedPost) { return $this->release($job,$revision,$now,$touchedPost); })); }
        catch (Throwable $e) { if ($touchedPost) { clean_post_cache($touchedPost); } throw $e; }
    }
    /**
     * The owner's "publish now" for any approved article. One approved without a time, while publication was off, is frozen and
     * released in the same transaction; one the timer could not release gets a second try. A failure leaves everything as it was.
     */
    public function now(int $job): int {
        cdca_need(current_user_can('manage_options') && current_user_can('publish_posts'), 'publication_forbidden');
        cdca_need(self::enabled(), 'publication_not_approved');
        $touchedPost=0;
        try { return $this->lock(fn()=>$this->store->tx(function() use ($job,&$touchedPost) {
            $j=$this->store->read($job,true); $row=$this->read($job,true);
            if (!$row || $row['status']==='cancelled') {
                cdca_need($j['status']==='approved', 'publication_not_approved');
                CDCA_Source_Change::approve($this->store,$j);
                $this->reserve($job,'user:'.get_current_user_id(),['approved'],false);
            } elseif ($row['status']==='error') { $this->update($job,['status'=>'scheduled','last_error'=>'']); }
            return $this->release($job,null,true,$touchedPost);
        })); }
        catch (Throwable $e) { if ($touchedPost) { clean_post_cache($touchedPost); } throw $e; }
    }
    /** Inside a transaction and the lock. */
    private function release(int $job, ?int $revision, bool $now, int &$touchedPost): int {
            $s=$this->store; $row=$this->read($job,true); $j=$s->read($job,true);
            cdca_need(self::enabled() && $row && $row['status']==='scheduled' && $j['status']==='approved' && !(int)$j['is_test'], 'publication_not_approved');
            cdca_need($revision===null || $revision===(int)$row['revision'], 'publication_stale');
            $payload=$this->payload($row);
            cdca_need(empty($payload['staging_test_only']), 'publication_test_only');
            // The owner may release any approved article at once; the timer only what is due.
            cdca_need($now || (int)$row['scheduled_at']<=$s->now(), 'publication_not_due');
            cdca_need(user_can((int)$row['approved_by'],'manage_options') && user_can((int)$row['approved_by'],'publish_posts'), 'publication_approval_revoked');
            $latest=$s->db->get_row($s->db->prepare("SELECT version,document_hash FROM {$s->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1",$job),ARRAY_A);
            cdca_need($latest && (int)$latest['version']===(int)$row['version'] && hash_equals($row['document_hash'],$latest['document_hash']), 'publication_version_changed');
            foreach (['hero','social'] as $kind) { cdca_publication_verify_asset($payload['assets'][$kind]); }
            $post=(int)$row['post_id'];
            if ($post) { cdca_need(get_post_status($post)==='draft' && get_post_meta($post,'_cdca_c2_publication',true)===(string)$job, 'publication_post_changed'); }
            if ($ai=$payload['document']['schema']==='cyberdat-ai-news-document/1') {
                $touchedPost=$post;$post=cdca_ai_story($post,$job,(int)$row['approved_by'],$payload['document'],$payload['snapshot']);
            } else {
            $hero=['url'=>cdca_publication_image_url($job,'hero'),'alt'=>$payload['assets']['hero']['alt']];
            $data=['post_type'=>'post','post_status'=>'draft','post_author'=>(int)$row['approved_by'],'post_title'=>cdca_preview_text(cdca_story_title($payload['document'],$payload['snapshot'])),'post_excerpt'=>cdca_preview_text(in_array($payload['document']['schema']??'',['cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8'],true)?cdca_story_title($payload['document'],$payload['snapshot']):$payload['document']['dek']),'post_content'=>cdca_article_render($payload['document'],$payload['snapshot'],['id'=>'publication-'.$job,'hero'=>$hero,'reviewed'=>true]),'post_category'=>[(int)$payload['category']],'comment_status'=>'closed','ping_status'=>'closed','meta_input'=>['_cdca_c2_publication'=>(string)$job,'_cdca_c2_document_schema'=>$payload['document']['schema']]];
            if ($post) { $data['ID']=$post; }
            $post=wp_insert_post(wp_slash($data),true);
            cdca_need(!is_wp_error($post) && $post>0, 'publication_post_write');
            }
            $touchedPost=$post;
            $this->update($job,['post_id'=>$post]);
            cdca_publication_featured($this,$post,$job,$payload['assets']['hero']);
            // Only this bounded server call may cross the global draft fence.
            self::$publishingPost=$post;
            try {
                $result=wp_update_post(['ID'=>$post,'post_status'=>'publish','post_date_gmt'=>gmdate('Y-m-d H:i:s',$s->now()),'post_date'=>get_date_from_gmt(gmdate('Y-m-d H:i:s',$s->now()))],true);
                cdca_need(!is_wp_error($result) && get_post_status($post)==='publish', 'publication_post_write');
            } finally { self::$publishingPost=0; }
            $this->update($job,['status'=>'published','slot_utc'=>$now?null:$row['slot_utc'],'published_at'=>$s->now(),'revision'=>(int)$row['revision']+1,'last_error'=>'']);
            $s->event($job,$now?'publication_now':'publication_published','approved','approved',$now?'user:'.get_current_user_id():'system:publication');
            return $post;
    }
    public function tick(): array {
        cdca_need(PHP_SAPI==='cli' && defined('WP_CLI') && WP_CLI, 'publication_forbidden');
        if (!self::enabled()) { return ['enabled'=>false,'published'=>[],'errors'=>[]]; }
        $s=$this->store; $published=[]; $errors=[];
        $ids=$s->db->get_col($s->db->prepare('SELECT job_id FROM '.$this->table()." WHERE status='scheduled' AND scheduled_at<=%d ORDER BY scheduled_at,job_id LIMIT 20",$s->now()));
        if ($s->db->last_error) {
            if (class_exists('CDCA_C2_Guardrails',false)) { CDCA_C2_Guardrails::alert(0,'PUBLICATION_ERROR'); }
            throw new CDCA_Error('publication_database');
        }
        foreach ($ids as $id) {
            try { $published[(int)$id]=$this->publish((int)$id); }
            catch (Throwable $e) {
                $code=$e instanceof CDCA_Error ? $e->getMessage() : 'publication_internal';
                if (in_array($code,['publication_busy','publication_test_only'],true)) { continue; }
                $errors[(int)$id]=$code;
                try {
                    $current=$this->read((int)$id);
                    if (in_array($code,['publication_not_approved','publication_not_due'],true) && $current && (in_array($current['status'],['published','cancelled'],true) || (int)$current['scheduled_at']>$s->now())) { unset($errors[(int)$id]);continue; }
                    $this->lock(fn()=>$s->tx(function() use ($id,$code) {
                        $r=$this->read((int)$id,true);
                        if ($r && $r['status']==='scheduled') {
                            $this->update((int)$id,['status'=>'error','last_error'=>substr($code,0,64),'revision'=>(int)$r['revision']+1]);
                            $this->store->event((int)$id,'publication_error','approved','approved','system:publication');
                        }
                    }));
                } catch (Throwable $recordError) {
                    // A database outage must not suppress the filesystem-spooled infrastructure alert.
                    $errors[(int)$id]='publication_database';
                }
                if (class_exists('CDCA_C2_Guardrails',false)) { CDCA_C2_Guardrails::alert((int)$id,'PUBLICATION_ERROR'); }
            }
        }
        return ['enabled'=>true,'published'=>$published,'errors'=>$errors];
    }
    public static function fence(array $data, array $input): array {
        $id=(int)($input['ID']??0);
        $marked=!empty($input['meta_input']['_cdca_c2_publication']) || ($id && get_post_meta($id,'_cdca_c2_publication',true));
        if ($marked && in_array($data['post_status']??'', ['publish','future','private'],true) && (!$id || self::$publishingPost!==$id)) {
            $data['post_status']=$id && get_post_status($id)==='publish' ? 'publish' : 'draft';
        }
        return $data;
    }
}

function cdca_publication_assets($store, int $job, array $saved): array {
    if (defined('CDCA_C2_ISOLATED_TEST') && CDCA_C2_ISOLATED_TEST && isset($GLOBALS['cdca_publication_test_assets'])) { return $GLOBALS['cdca_publication_test_assets']; }
    cdca_need(cdca_images_v4($saved) && cdca_cover_active(), 'publication_approved_cover_required');
    cdca_images_approval_guard($store,$job);
    $cover=cdca_cover_service($store)->current($job,(int)$saved['version'],$saved['document_hash'],true);
    $out=[];
    foreach (['hero','social'] as $kind) {
        $asset=cdca_cover_service($store)->file($cover,$kind);
        $out[$kind]=['path'=>$asset['path'],'sha256'=>$asset['sha256'],'mime'=>$asset['mime'],'alt'=>'AI-generated illustration of '.$cover['facts']['product'].'.'];
    }
    // The same picture without words, for the lists of the site. It never holds up a publication.
    try { $s=cdca_images_service($store)->selected($job,(int)$saved['version'],$saved['document_hash']);$r=$s['batch']['receipts'][$s['selection']['variant_id'].'-hero'];$out['background']=['path'=>$s['hero_path'],'sha256'=>$r['sanitized_sha256'],'mime'=>$r['mime'],'alt'=>'']; }
    catch (Throwable $e) { /* The lists show the cover instead. */ }
    return $out;
}
function cdca_publication_verify_asset(array $asset, string $folder='covers'): void {
    $root='/var/lib/cyberdat-staging/content-c2/'.$folder;
    if (defined('CDCA_C2_ISOLATED_TEST') && CDCA_C2_ISOLATED_TEST) { $root=$GLOBALS['cdca_publication_test_root'.($folder==='covers'?'':'_'.$folder)]??$root; }
    cdca_need(isset($asset['path'],$asset['sha256'],$asset['mime']) && dirname($asset['path'])===$root && realpath($asset['path'])===$asset['path'] && !is_link($asset['path']) && is_file($asset['path']) && filesize($asset['path'])<=8388608 && hash_equals($asset['sha256'],hash_file('sha256',$asset['path'])), 'publication_asset_integrity');
}
function cdca_publication_featured(CDCA_Publications $service, int $post, int $job, array $asset): void {
    $db=$service->store->db;
    $ids=$db->get_col($db->prepare("SELECT post_id FROM {$db->postmeta} WHERE meta_key='_cdca_c2_publication_image' AND meta_value=%s LIMIT 2",(string)$job));
    cdca_need(count($ids)<=1,'publication_duplicate_image');
    $id=(int)($ids[0]??0);
    if (!$id) {
        $id=wp_insert_attachment(['post_status'=>'private','post_parent'=>$post,'post_title'=>'AI-generated illustration','post_excerpt'=>'Illustration: AI-generated','post_mime_type'=>$asset['mime'],'meta_input'=>['_cdca_c2_publication_image'=>(string)$job,'_wp_attachment_image_alt'=>$asset['alt']]],$asset['path'],$post,true);
        cdca_need(!is_wp_error($id) && $id>0,'publication_image_write');
        wp_update_attachment_metadata($id,['width'=>1600,'height'=>900,'file'=>$asset['path'],'sizes'=>[]]);
    }
    update_post_meta($post,'_thumbnail_id',$id);
    cdca_need(get_post_thumbnail_id($post)===$id,'publication_image_write');
}
/** The picture without words, or the cover where there is none: older articles, a file that is gone. */
function cdca_publication_public_asset(CDCA_Publications $service, array $row, string $kind): array {
    $assets=$service->payload($row)['assets'];
    if ($kind==='background') {
        try {
            if (empty($assets['background'])) { $s=cdca_images_service($service->store)->selected((int)$row['job_id'],(int)$row['version'],$row['document_hash']);$x=$s['batch']['receipts'][$s['selection']['variant_id'].'-hero'];$assets['background']=['path'=>$s['hero_path'],'sha256'=>$x['sanitized_sha256'],'mime'=>$x['mime']]; }
            cdca_publication_verify_asset($assets['background'],'illustrations'); return $assets['background'];
        } catch (Throwable $e) { $kind='hero'; }
    }
    cdca_publication_verify_asset($assets[$kind]); return $assets[$kind];
}
/** For the lists of the theme: the address of the picture without words of a published article, '' for every other post. */
function cdca_publication_clean_image(int $post): string {
    $job=(int)get_post_meta($post,'_cdca_c2_publication',true);
    return $job && get_post_status($post)==='publish' ? cdca_publication_image_url($job,'background') : '';
}
/** The logo the cover of this publication was approved with, null without one. */
function cdca_publication_logo_asset(CDCA_Publications $service, array $row): ?array {
    $path=cdca_cover_service($service->store)->approvedLogo((int)$row['job_id'],(int)$row['version'],$row['document_hash']);
    return $path===null ? null : ['path'=>$path,'mime'=>'image/png'];
}
/** For the lists of the theme: address and size of that logo, null for every other post. */
function cdca_publication_logo(int $post): ?array {
    static $known=[];
    if (array_key_exists($post,$known)) { return $known[$post]; }
    $job=(int)get_post_meta($post,'_cdca_c2_publication',true); $out=null;
    if ($job && get_post_status($post)==='publish') {
        try {
            $service=new CDCA_Publications(new CDCA_Store()); $row=$service->read($job);
            $asset=$row && $row['status']==='published' && (int)$row['post_id']===$post ? cdca_publication_logo_asset($service,$row) : null;
            if ($asset && ($size=getimagesize($asset['path']))) { $out=['url'=>cdca_publication_image_url($job,'logo'),'width'=>$size[0],'height'=>$size[1]]; }
        } catch (Throwable $e) { /* The list shows the picture alone. */ }
    }
    return $known[$post]=$out;
}
function cdca_publication_image_url(int $job, string $kind): string {
    return add_query_arg(['action'=>'cdca_publication_image','job'=>$job,'rendition'=>$kind],admin_url('admin-post.php'));
}
function cdca_publication_approved($store, int $job, string $actor): void {
    if (CDCA_Publications::enabled() || CDCA_Publications::slotTestActive($store,$job)) { (new CDCA_Publications($store))->approved($job,$actor); }
}
function cdca_publication_revoked($store, int $job): void {
    if (CDCA_Publications::enabled()) { (new CDCA_Publications($store))->revoke($job); }
}
function cdca_publication_hooks(): void {
    add_filter('wp_insert_post_data',[CDCA_Publications::class,'fence'],PHP_INT_MAX,2);
    add_filter('wp_get_attachment_url',static function($url,$id) {
        $job=(int)get_post_meta($id,'_cdca_c2_publication_image',true);
        if (!$job) { return $url; }
        $r=(new CDCA_Publications(new CDCA_Store()))->read($job);
        return $r && $r['status']==='published' && get_post_status((int)$r['post_id'])==='publish' ? cdca_publication_image_url($job,'hero') : '';
    },20,2);
    $image=static function() {
        try {
            $job=filter_var($_GET['job']??null,FILTER_VALIDATE_INT); $kind=$_GET['rendition']??'';
            cdca_need($job>0 && in_array($kind,['hero','social','background','logo'],true), 'publication_not_public');
            $service=new CDCA_Publications(new CDCA_Store()); $r=$service->read($job);
            cdca_need($r && $r['status']==='published' && get_post_status((int)$r['post_id'])==='publish', 'publication_not_public');
            $asset=$kind==='logo'?cdca_publication_logo_asset($service,$r):cdca_publication_public_asset($service,$r,$kind);
            cdca_need($asset!==null, 'publication_not_public');
            header('Content-Type: '.$asset['mime']); header('X-Content-Type-Options: nosniff');
            header('Cache-Control: public, max-age=300'); header('Content-Length: '.filesize($asset['path']));
            readfile($asset['path']); exit;
        } catch (Throwable $e) { wp_die('Image unavailable.','Image',['response'=>404]); }
    };
    add_action('admin_post_cdca_publication_image',$image); add_action('admin_post_nopriv_cdca_publication_image',$image);
    foreach (['wpseo_opengraph_image','wpseo_twitter_image','rank_math/opengraph/facebook/image','rank_math/opengraph/twitter/image'] as $filter) {
        add_filter($filter,static function($old) { $post=(int)get_queried_object_id();$job=(int)get_post_meta($post,'_cdca_c2_publication',true);return $job && get_post_status($post)==='publish' ? cdca_publication_image_url($job,'social') : $old; });
    }
    add_action('wp_head',static function() {
        if (defined('WPSEO_VERSION') || defined('RANK_MATH_VERSION') || !is_singular(['post','ai_news'])) { return; }
        $job=(int)get_post_meta(get_queried_object_id(),'_cdca_c2_publication',true);
        if ($job && get_post_status(get_queried_object_id())==='publish') {
            $url=esc_url(cdca_publication_image_url($job,'social'));
            echo '<meta property="og:image" content="'.$url.'"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta name="twitter:image" content="'.$url.'">';
        }
    },20);
    if (defined('WP_CLI') && WP_CLI && class_exists('WP_CLI')) {
        WP_CLI::add_command('cyberdat-content publication-tick',static function() {
            $r=(new CDCA_Publications(new CDCA_Store()))->tick(); WP_CLI::line(wp_json_encode($r));
            if ($r['errors']) { WP_CLI::halt(1); }
        });
        WP_CLI::add_command('cyberdat-content publication-install',static function() { CDCA_Publications::install(); WP_CLI::success('Publication table ready; feature remains disabled.'); });
    }
}
require_once __DIR__.'/publication-admin.php';

/** The existing article template can read a published immutable document without editor credentials. */
function cdca_publication_article_data(int $post): ?array {
    if (!cdca_stage() || get_post_status($post)!=='publish') { return null; }
    $job=(int)get_post_meta($post,'_cdca_c2_publication',true);
    if (!$job) { return null; }
    try {
        $service=new CDCA_Publications(new CDCA_Store());$r=$service->read($job);
        if (!$r || $r['status']!=='published' || (int)$r['post_id']!==$post) { return null; }
        $p=$service->payload($r);
        if (($p['document']['schema']??'')==='cyberdat-ai-news-document/1') { return null; } // the page of AI News reads its own fields
        return ['document'=>$p['document'],'snapshot'=>$p['snapshot'],'id'=>'publication-'.$job,'hero'=>['url'=>cdca_publication_image_url($job,'hero'),'alt'=>$p['assets']['hero']['alt']]];
    } catch (Throwable $e) { return null; }
}
function cdca_publication_render_reviewed(array $doc, array $options): bool {
    if (!preg_match('/^publication-([1-9][0-9]*)$/D',(string)($options['id']??''),$m)) { return false; }
    $s=new CDCA_Publications(new CDCA_Store());$r=$s->read((int)$m[1]);
    return $r && $r['status']==='published' && get_post_status((int)$r['post_id'])==='publish' && hash_equals($r['document_hash'],CDCA_C2_JSON::hash(CDCA_C2_JSON::object($doc)));
}
