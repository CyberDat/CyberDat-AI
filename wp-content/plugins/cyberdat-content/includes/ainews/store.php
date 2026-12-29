<?php
/**
 * What AI News keeps for itself: its news, its sources, its journal and the tasks of the PC. The articles are ordinary jobs of the
 * Content Queue with the template ai_news; they have no row in c2_jobs, so nothing of Cybersecurity ever claims, counts or recovers them.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_AI_Store {
 public const TEMPLATE='ai_news';
 public const TABLES=['ai_items','ai_sources','ai_log','ai_tasks'];
 public function __construct(public readonly CDCA_Store $s) {}
 public static function schemas(string $p,string $charset): array {return [
  "CREATE TABLE {$p}ai_items (id bigint unsigned NOT NULL AUTO_INCREMENT, source varchar(32) NOT NULL, url_hash char(64) NOT NULL, url varchar(1024) NOT NULL, title varchar(400) NOT NULL, published bigint NOT NULL DEFAULT 0, lead text NOT NULL, body longtext NOT NULL, state varchar(12) NOT NULL, reason varchar(40) NOT NULL DEFAULT '', event varchar(120) NOT NULL DEFAULT '', event_title varchar(400) NOT NULL DEFAULT '', kind varchar(24) NOT NULL DEFAULT '', weight int NOT NULL DEFAULT 0, judged bigint NOT NULL DEFAULT 0, tries int NOT NULL DEFAULT 0, job_id bigint unsigned NOT NULL DEFAULT 0, created bigint NOT NULL, updated bigint NOT NULL, PRIMARY KEY  (id), UNIQUE KEY url_hash (url_hash), KEY state (state,published), KEY source (source,state)) ENGINE=InnoDB $charset;",
  "CREATE TABLE {$p}ai_sources (source varchar(32) NOT NULL, next_at bigint NOT NULL DEFAULT 0, last_try bigint NOT NULL DEFAULT 0, last_ok bigint NOT NULL DEFAULT 0, error varchar(64) NOT NULL DEFAULT '', found int NOT NULL DEFAULT 0, PRIMARY KEY  (source)) ENGINE=InnoDB $charset;",
  "CREATE TABLE {$p}ai_log (id bigint unsigned NOT NULL AUTO_INCREMENT, created bigint NOT NULL, code varchar(40) NOT NULL, source varchar(32) NOT NULL DEFAULT '', item_id bigint unsigned NOT NULL DEFAULT 0, job_id bigint unsigned NOT NULL DEFAULT 0, note varchar(500) NOT NULL DEFAULT '', PRIMARY KEY  (id), KEY created (created)) ENGINE=InnoDB $charset;",
  "CREATE TABLE {$p}ai_tasks (id bigint unsigned NOT NULL AUTO_INCREMENT, kind varchar(12) NOT NULL, job_id bigint unsigned NOT NULL DEFAULT 0, revision int NOT NULL DEFAULT 0, state varchar(12) NOT NULL, worker_id varchar(32) NOT NULL DEFAULT '', token_hash char(64) NOT NULL DEFAULT '', lease_until bigint NOT NULL DEFAULT 0, tries int NOT NULL DEFAULT 0, payload longtext NOT NULL, answer text NOT NULL, error varchar(64) NOT NULL DEFAULT '', created bigint NOT NULL, updated bigint NOT NULL, PRIMARY KEY  (id), KEY state (state,kind), KEY job_id (job_id)) ENGINE=InnoDB $charset;",
 ];}
 public static function install(): void {
  cdca_need(cdca_stage(),'staging_only');global $wpdb;require_once ABSPATH.'wp-admin/includes/upgrade.php';$s=new CDCA_Store();foreach(self::schemas($s->p,$wpdb->get_charset_collate()) as $sql){dbDelta($sql);}
  foreach(self::TABLES as $t){cdca_need($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($s->p.$t)))===$s->p.$t,'ai_schema');}update_option('cdca_ai_schema','1',true);
 }
 /** Installed files alone do nothing: the tables come from one command, the work from another. */
 public static function installed(): bool {return get_option('cdca_ai_schema','')==='1';}
 public static function enabled(): bool {return self::installed()&&get_option('cdca_ai_enabled','')==='1';}

 public function t(string $name): string {return $this->s->p.'ai_'.$name;}
 public function now(): int {return $this->s->now();}
 private function ok(): void {cdca_need(!$this->s->db->last_error,'ai_database');}
 public function rows(string $sql,mixed ...$a): array {$r=$this->s->db->get_results($a?$this->s->db->prepare($sql,...$a):$sql,ARRAY_A);$this->ok();return $r?:[];}
 public function row(string $sql,mixed ...$a): ?array {return $this->rows($sql,...$a)[0]??null;}
 public function insert(string $table,array $d): int {cdca_need($this->s->db->insert($this->t($table),$d)!==false,'ai_database');return (int)$this->s->db->insert_id;}
 public function update(string $table,array $d,array $w): void {cdca_need($this->s->db->update($this->t($table),$d,$w)!==false,'ai_database');}
 public function log(string $code,string $note='',string $source='',int $item=0,int $job=0): void {$this->insert('log',['created'=>$this->now(),'code'=>substr($code,0,40),'source'=>$source,'item_id'=>$item,'job_id'=>$job,'note'=>mb_substr($note,0,480)]);}
 public function item(int $id): array {$r=$this->row("SELECT * FROM {$this->t('items')} WHERE id=%d",$id);cdca_need($r!==null,'ai_item');return $r;}
 public function drop(array $item,string $reason,string $note=''): void {$this->update('items',['state'=>'dropped','reason'=>$reason,'body'=>'','updated'=>$this->now()],['id'=>$item['id']]);$this->log($reason,trim($item['title'].($note!==''?' · '.$note:'')),$item['source'],(int)$item['id']);}

 // ---- the day of Berlin and its own counter
 public function day(int $at): int {return (new DateTimeImmutable('@'.$at))->setTimezone(new DateTimeZone(CDCA_AI_Sources::policy('zone')))->setTime(0,0)->getTimestamp();}
 /** Articles begun today; what the owner refused was begun too. */
 public function places(): int {$r=$this->row("SELECT COUNT(*) n,MAX(created) last FROM {$this->s->p}jobs WHERE template=%s AND is_test=0 AND created>=%d",self::TEMPLATE,$this->day($this->now()));return max(0,(int)CDCA_AI_Sources::policy('per_day')-(int)$r['n']);}
 public function rested(): bool {$r=$this->row("SELECT MAX(created) last FROM {$this->s->p}jobs WHERE template=%s AND is_test=0",self::TEMPLATE);return (int)$r['last']<=$this->now()-3600*(int)CDCA_AI_Sources::policy('hours_between');}
 /** Is an article of ours still being written? One at a time. */
 public function busy(): bool {return $this->row("SELECT id FROM {$this->t('tasks')} WHERE kind='article' AND state IN ('open','leased') LIMIT 1")!==null;}
 public function told(): array {return $this->rows("SELECT event,MAX(event_title) title,MAX(updated) at FROM {$this->t('items')} WHERE state='used' AND updated>%d GROUP BY event ORDER BY at DESC LIMIT 60",$this->now()-86400*(int)CDCA_AI_Sources::policy('repeat_days'));}
}
