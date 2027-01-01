<?php
/**
 * What the approval in Telegram keeps: the Russian texts of a version, the messages of an article, and what each button stands for.
 * Three tables of its own; nothing here writes to a job, a version, a cover or a reservation.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_TG_Store {
 /** The jobs of the first pilots and the two test reservations: they never come to Telegram (owner). */
 public const HELD=[14,15,16,17,18,19];
 public const ENABLED='cdca_telegram_enabled',OWNER='cdca_telegram_owner',SINCE='cdca_telegram_since',ALIVE='cdca_telegram_alive';
 /** The listener has to have spoken with Telegram this recently, or the PC goes on telling the owner itself. */
 public const SILENT_S=600;
 private const TRIES=3;
 public function __construct(public readonly CDCA_Store $s) {}
 public static function schemas(string $p,string $charset): array {return [
"CREATE TABLE {$p}tg_texts (
job_id bigint(20) unsigned NOT NULL,
version int(10) unsigned NOT NULL,
texts_sha256 char(64) NOT NULL,
ru longtext NOT NULL,
english int(10) unsigned NOT NULL DEFAULT 0,
model varchar(100) NOT NULL DEFAULT '',
tries int(10) unsigned NOT NULL DEFAULT 0,
updated bigint(20) unsigned NOT NULL,
PRIMARY KEY  (job_id,version)
) ENGINE=InnoDB $charset;",
"CREATE TABLE {$p}tg_messages (
job_id bigint(20) unsigned NOT NULL,
version int(10) unsigned NOT NULL,
seen bigint(20) unsigned NOT NULL,
body longtext NOT NULL,
closed int(10) unsigned NOT NULL DEFAULT 0,
updated bigint(20) unsigned NOT NULL,
PRIMARY KEY  (job_id)
) ENGINE=InnoDB $charset;",
"CREATE TABLE {$p}tg_buttons (
token char(22) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
target char(64) NOT NULL,
job_id bigint(20) unsigned NOT NULL,
version int(10) unsigned NOT NULL,
document_hash char(64) NOT NULL,
signature varchar(64) NOT NULL,
revision int(10) unsigned NOT NULL,
slot bigint(20) unsigned NOT NULL,
action varchar(16) NOT NULL,
reason varchar(16) NOT NULL,
created bigint(20) unsigned NOT NULL,
PRIMARY KEY  (token),
UNIQUE KEY target (target),
KEY created (created)
) ENGINE=InnoDB $charset;"];}
 public static function install(int $owner): void {
  global $wpdb;cdca_need(cdca_stage()&&$owner>0&&user_can($owner,'manage_options')&&user_can($owner,'publish_posts'),'telegram_owner');
  require_once ABSPATH.'wp-admin/includes/upgrade.php';$p=(new CDCA_Store())->p;foreach(self::schemas($p,$wpdb->get_charset_collate()) as $sql){dbDelta($sql);}
  cdca_need(self::installed(true),'telegram_schema');update_option(self::OWNER,$owner,false);
 }
 public static function installed(bool $fresh=false): bool {
  static $known=null;if($known&&!$fresh){return true;}global $wpdb;$p=(new CDCA_Store())->p;
  foreach(['tg_texts','tg_messages','tg_buttons'] as $t){if($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($p.$t)))!==$p.$t){return false;}}return $known=true;
 }
 public static function enabled(): bool {return in_array(get_option(self::ENABLED,false),[true,1,'1'],true)&&self::installed();}
 public static function alive(int $now): bool {$at=(int)get_option(self::ALIVE,0);return $at>0&&$now-$at<self::SILENT_S;}

 public function rows(string $sql,mixed ...$args): array {$r=$this->s->db->get_results($args?$this->s->db->prepare($sql,...$args):$sql,ARRAY_A);cdca_need(!$this->s->db->last_error,'telegram_database');return $r?:[];}
 public function version(int $job): ?array {return $this->rows("SELECT * FROM {$this->s->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1",$job)[0]??null;}
 /** A real article whose cover and time one press can settle: the same rule as on the site. */
 public function covers(array $job,?array $version): bool {return !in_array((int)$job['id'],self::HELD,true)&&CDCA_One_Button::covers($job,$version);}
 public static function draft(array $job): bool {return in_array($job['status'],['draft_ready','in_review'],true);}
 public static function owned(array $version): bool {return isset(json_decode($version['quality'],true)['owner_version']);}

 // ---- the texts
 /** The article as the reader gets it: [blocks, names, texts, hash]; null when its evidence does not pass. $rules: of the version table, when not those of today. */
 public function article(array $version,?int $rules=null): ?array {
  $snapshot=cdca_admin_version_snapshot($this->s,(int)$version['job_id'],json_decode($version['quality'],true));if($snapshot===null){return null;}if($rules!==null){$snapshot['version_table']=$rules;}
  $doc=json_decode($version['document'],true);$blocks=CDCA_TG_Text::blocks($doc,$snapshot);$names=CDCA_TG_Text::names($doc,$snapshot);$texts=CDCA_TG_Text::texts($blocks,$names);
  return ['doc'=>$doc,'snapshot'=>$snapshot,'blocks'=>$blocks,'names'=>$names,'texts'=>$texts,'hash'=>CDCA_TG_Text::hash($texts)];
 }
 /**
  * The Russian article for this version. After a correction of the owner the translation of the version before it stays, and the
  * corrected places stand in it in their new English words.
  * @return array{blocks:array,places:?int,english:int}|null  places: how many were corrected; null without a correction
  */
 public function russian(array $version,array $article): ?array {
  $rows=$this->rows("SELECT * FROM {$this->s->p}tg_texts WHERE job_id=%d AND ru<>'' ORDER BY version DESC",(int)$version['job_id']);
  foreach($rows as $r){if(hash_equals($article['hash'],$r['texts_sha256'])){return ['blocks'=>CDCA_TG_Text::russian($article['blocks'],json_decode($r['ru'],true)),'places'=>null,'english'=>(int)$r['english']];}}
  // The same words with another version table count as a correction, too: nobody has to translate the article again for two cells.
  $base=self::owned($version)?$this->written((int)$version['job_id'],(int)$version['version']):(int)$version['version'];
  foreach($rows as $r){
   if((int)$r['version']<$base||(int)$r['version']>(int)$version['version']){continue;}
   $old=(int)$r['version']===(int)$version['version']?$version:($this->rows("SELECT * FROM {$this->s->p}versions WHERE job_id=%d AND version=%d",$version['job_id'],$r['version'])[0]??null);
   $was=null;foreach($old?[null,1]:[] as $rules){$a=$this->article($old,$rules);if($a&&hash_equals($a['hash'],$r['texts_sha256'])){$was=$a;break;}}
   if($was){[$blocks,$places]=CDCA_TG_Text::corrected($was['blocks'],CDCA_TG_Text::russian($was['blocks'],json_decode($r['ru'],true)),$article['blocks']);return ['blocks'=>$blocks,'places'=>$places,'english'=>(int)$r['english']];}
  }
  return null;
 }
 /** The corrected article while there is no translation: in English, with the same marks. */
 public function english(array $version,array $article): array {
  $old=self::owned($version)?$this->rows("SELECT * FROM {$this->s->p}versions WHERE job_id=%d AND version=%d",$version['job_id'],$this->written((int)$version['job_id'],(int)$version['version']))[0]??null:null;$was=$old?$this->article($old):null;
  if(!$was){return ['blocks'=>$article['blocks'],'places'=>null,'english'=>0];}[$blocks,$places]=CDCA_TG_Text::corrected($was['blocks'],$was['blocks'],$article['blocks']);return ['blocks'=>$blocks,'places'=>$places,'english'=>0];
 }
 /** The newest version of the worker up to this one: a correction of the owner belongs to it. */
 public function written(int $job,int $upTo): int {return max([0,...array_filter($this->s->workerVersions($job),static fn($v)=>$v<=$upTo)]);}
 /** The next draft for the PC, or the one it asks for. Offered three times at most, so that one bad text does not hold the night up. */
 public function claim(?int $job): ?array {
  $jobs=$job!==null?$this->rows("SELECT * FROM {$this->s->p}jobs WHERE id=%d AND status IN ('draft_ready','in_review') AND is_test=0",$job)
   :$this->rows("SELECT j.* FROM {$this->s->p}jobs j JOIN (SELECT job_id,MAX(created) AS written FROM {$this->s->p}versions GROUP BY job_id) v ON v.job_id=j.id WHERE j.status IN ('draft_ready','in_review') AND j.is_test=0 ORDER BY v.written DESC,j.id DESC LIMIT 60");
  foreach($jobs as $j){
   $id=(int)$j['id'];$v=$this->version($id);if(!$this->covers($j,$v)||$job===null&&!$this->approvable($j,$v)){continue;}
   $known=$this->rows("SELECT version,tries FROM {$this->s->p}tg_texts WHERE job_id=%d",$id);$mine=array_values(array_filter($known,static fn($r)=>(int)$r['version']===(int)$v['version']))[0]??null;
   if($mine&&(int)$mine['tries']>=self::TRIES){continue;}
   try{$a=$this->article($v);}catch(Throwable $e){error_log('CyberDat Telegram: job '.$id.' has no texts, '.get_class($e).' line '.$e->getLine());continue;}
   if($a===null||!$a['texts']||$this->russian($v,$a)!==null){continue;}
   $this->s->query($this->s->db->prepare("INSERT INTO {$this->s->p}tg_texts (job_id,version,texts_sha256,ru,tries,updated) VALUES (%d,%d,%s,'',1,%d) ON DUPLICATE KEY UPDATE ru=IF(texts_sha256=VALUES(texts_sha256),ru,''),texts_sha256=VALUES(texts_sha256),tries=tries+1,updated=VALUES(updated)",$id,$v['version'],$a['hash'],$this->s->now()));
   return ['job_id'=>$id,'version'=>(int)$v['version'],'texts_sha256'=>$a['hash'],'names'=>$a['names'],'texts'=>$a['texts']];
  }
  return null;
 }
 /** Would the button of the site take it now: the cover is there, the facts passed, nothing at the source stands against it. */
 private function approvable(array $j,array $v): bool {
  if((json_decode($v['quality'],true)['server_checks']['facts_valid']??null)!==true){return false;}
  try{cdca_cover_service($this->s)->current((int)$j['id'],(int)$v['version'],$v['document_hash']);return CDCA_Source_Change::look($this->s,$j,$v,false)['refused']==='';}catch(Throwable $e){return false;}
 }
 /** True when the translation belongs to the text as it is now. */
 public function keep(int $job,int $version,string $hash,string $model,array $ru): bool {
  $v=$this->rows("SELECT * FROM {$this->s->p}versions WHERE job_id=%d AND version=%d",$job,$version)[0]??null;$j=$this->rows("SELECT * FROM {$this->s->p}jobs WHERE id=%d",$job)[0]??null;
  if(!$v||!$j||in_array($job,self::HELD,true)||(int)$j['is_test']){return false;}$a=$this->article($v);if($a===null||!hash_equals($a['hash'],$hash)){return false;}
  $texts=array_column($a['texts'],'text','id');$kept=[];
  foreach($ru as $id=>$t){CDCA_C2_Error::need(isset($texts[$id])&&is_string($t)&&mb_check_encoding($t,'UTF-8')&&trim($t)!==''&&mb_strlen($t)<=200+4*mb_strlen($texts[$id])&&!preg_match('/[\x00-\x08\x0B-\x1F\x7F]/',$t),'INVALID_SCHEMA');$kept[$id]=trim($t);}
  CDCA_C2_Error::need((bool)$kept,'INVALID_SCHEMA');
  $this->s->query($this->s->db->prepare("INSERT INTO {$this->s->p}tg_texts (job_id,version,texts_sha256,ru,english,model,tries,updated) VALUES (%d,%d,%s,%s,%d,%s,1,%d) ON DUPLICATE KEY UPDATE texts_sha256=VALUES(texts_sha256),ru=VALUES(ru),english=VALUES(english),model=VALUES(model),updated=VALUES(updated)",$job,$version,$hash,cdca_json($kept),count($texts)-count($kept),mb_substr($model,0,100),$this->s->now()));
  return true;
 }

 // ---- the messages
 public function message(int $job): ?array {$r=$this->rows("SELECT * FROM {$this->s->p}tg_messages WHERE job_id=%d",$job)[0]??null;return $r?['job_id'=>(int)$r['job_id'],'version'=>(int)$r['version'],'seen'=>(int)$r['seen'],'closed'=>(int)$r['closed'],'body'=>json_decode($r['body'],true)]:null;}
 public function save(array $m): void {
  $this->s->query($this->s->db->prepare("INSERT INTO {$this->s->p}tg_messages (job_id,version,seen,body,closed,updated) VALUES (%d,%d,%d,%s,%d,%d) ON DUPLICATE KEY UPDATE version=VALUES(version),seen=VALUES(seen),body=VALUES(body),closed=VALUES(closed),updated=VALUES(updated)",$m['job_id'],$m['version'],$m['seen'],cdca_json($m['body']),$m['closed'],$this->s->now()));
 }
 /** The number in a button says nothing; what it stands for is here. The same target keeps its number. */
 public function token(array $b): string {
  $b=['job_id'=>(int)$b['job_id'],'version'=>(int)$b['version'],'document_hash'=>$b['document_hash'],'signature'=>$b['signature'],'revision'=>(int)$b['revision'],'slot'=>(int)$b['slot'],'action'=>$b['action'],'reason'=>$b['reason']??''];$target=cdca_hash($b);
  $find=fn()=>$this->rows("SELECT token FROM {$this->s->p}tg_buttons WHERE target=%s",$target)[0]['token']??null;$token=$find();if($token!==null){return $token;}
  $this->s->query($this->s->db->prepare("INSERT IGNORE INTO {$this->s->p}tg_buttons (token,target,job_id,version,document_hash,signature,revision,slot,action,reason,created) VALUES (%s,%s,%d,%d,%s,%s,%d,%d,%s,%s,%d)",rtrim(strtr(base64_encode(random_bytes(16)),'+/','-_'),'='),$target,...[...array_values($b),$this->s->now()]));
  $token=$find();cdca_need($token!==null,'telegram_database');return $token;
 }
 public function button(string $token): ?array {return preg_match('/^[A-Za-z0-9_-]{22}$/D',$token)===1?$this->rows("SELECT * FROM {$this->s->p}tg_buttons WHERE token=%s",$token)[0]??null:null;}
 public function tidy(): void {$this->s->query($this->s->db->prepare("DELETE FROM {$this->s->p}tg_buttons WHERE created<%d LIMIT 1000",$this->s->now()-90*86400));}
}
