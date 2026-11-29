<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

/** Explicit operator-only commands. Merely loading the plugin runs none of them. */
final class CDCA_C2_CLI {
    private function authorize(): void {CDCA_C2_Error::need(defined('WP_CLI')&&WP_CLI&&cdca_stage()&&current_user_can('manage_options'),'WORKER_FORBIDDEN');}
    private function store(): CDCA_C2_Store {$this->authorize();$c=CDCA_C2_Config::load();CDCA_C2_Error::need($c!==null,'CAPACITY_UNAVAILABLE');$schema=new CDCA_C2_Schema();return new CDCA_C2_Store($c,$schema,new CDCA_C2_Facts($schema->caps()));}
    /** Adds only C2 metadata tables; existing v1 queue must already be installed. */
    public function install(): void {
        $s=$this->store();global $wpdb;require_once ABSPATH.'wp-admin/includes/upgrade.php';
        foreach(['jobs','versions','events','agents'] as $name){CDCA_C2_Error::need($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($s->p.$name)))===$s->p.$name,'CAPACITY_UNAVAILABLE');}
        foreach(CDCA_C2_Store::c2Schemas($s->p,$wpdb->get_charset_collate()) as $sql){dbDelta($sql);}
        $s->query($wpdb->prepare("INSERT IGNORE INTO {$s->p}c2_control(id,mode,revision,updated) VALUES(1,'paused',1,%d)",time()));
        WP_CLI::success('Additive C2 metadata ready; existing control preserved, new control paused.');
    }
    /** Set control, without changing a lease or running generation.
     * @synopsis <running|paused|draining>
     */
    public function mode($args): void {$this->store()->operatorMode($args[0]??'');WP_CLI::success('Control updated.');}
    /** Read only a SHA256 verifier from stdin; the actual token is never accepted by this command.
     * @synopsis --worker=<id> --key-id=<uuid>
     */
    public function issue($args,$options): void {$s=$this->store();$line=stream_get_contents(STDIN,66);CDCA_C2_Error::need(is_string($line),'INVALID_SCHEMA');$s->operatorIssue($options['worker']??'',$options['key-id']??'',rtrim($line,"\r\n"),'user:'.get_current_user_id());WP_CLI::success('Verifier registered; no credential printed.');}
    /** @synopsis --worker=<id> [--key-id=<uuid>] */
    public function revoke($args,$options): void {$this->store()->operatorRevoke($options['worker']??'',$options['key-id']??null);WP_CLI::success('Revocation committed.');}
    /** Clear a worker's local-storage block only after the operator has checked its storage.
     * @synopsis --worker=<id>
     */
    public function unblock($args,$options): void {$this->store()->operatorUnblock($options['worker']??'');WP_CLI::success('Operator reviewed worker block.');}
    /** Freeze current sufficiently scoped evidence; annotations are source-bound CP spans, not invented aliases.
     * @synopsis --job=<id> --annotations=<file>
     */
    public function freeze($args,$options): void {
        $s=$this->store();$id=(int)($options['job']??0);$path=$options['annotations']??'';
        CDCA_C2_Error::need(is_file($path)&&!is_link($path)&&filesize($path)<=200000,'INVALID_SCHEMA');$annotations=json_decode(file_get_contents($path),true,32,JSON_THROW_ON_ERROR);CDCA_C2_Error::need(is_array($annotations)&&array_is_list($annotations),'INVALID_SCHEMA');
        $s->tx(function()use($s,$id,$annotations){$j=$s->read($id,true);CDCA_C2_Error::need(cdca_research_current($j),'INPUT_CHANGED');$legacy=cdca_job_brief($j);$uuid=wp_generate_uuid4();$input=CDCA_C2_Input::build($j,$legacy,$s->config,$s->schema,$s->facts,$uuid,$s->now(),$annotations);$s->freeze($id,$input,cdca_hash($legacy),'user:'.get_current_user_id());});
        WP_CLI::success('Immutable snapshot frozen; no claim, generation or source request.');
    }
}
if(defined('WP_CLI')&&WP_CLI&&class_exists('WP_CLI')){WP_CLI::add_command('cyberdat-content c2','CDCA_C2_CLI');}
