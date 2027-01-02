<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/auto-plan.php';
require_once __DIR__.'/auto-trace.php';require_once __DIR__.'/identity-batch.php';
/** Separate C2 admission ledger. Existing jobs, versions and Research remain authoritative. */
final class CDCA_C2_Auto_Import {
 public function __construct(public readonly CDCA_Store $s) {}
 public static function schemas(string $p,string $charset): array {
  return array_merge(CDCA_C2_Identity_Registry::schemas($p,$charset),CDCA_C2_Identity_Batch::membersSchema($p,$charset),["CREATE TABLE {$p}c2_import_control (
 id bigint(20) unsigned NOT NULL,
 enabled tinyint(4) NOT NULL DEFAULT 0,
 daily_limit int(11) NOT NULL DEFAULT 6,
 summary_time varchar(5) NOT NULL DEFAULT '08:00',
 revision bigint(20) unsigned NOT NULL DEFAULT 1,
 updated bigint(20) unsigned NOT NULL,
 PRIMARY KEY  (id)
) ENGINE=InnoDB $charset;",
 "CREATE TABLE {$p}c2_imports (
 id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
 job_id bigint(20) unsigned NOT NULL,
 research_item bigint(20) unsigned NOT NULL,
 identity_key char(64) NOT NULL,
 source_hash char(64) NOT NULL,
 created bigint(20) unsigned NOT NULL,
 local_day varchar(10) NOT NULL,
 assessment longtext NOT NULL,
 PRIMARY KEY  (id),
 UNIQUE KEY job_id (job_id),
 KEY identity_created (identity_key,created),
 KEY local_day (local_day)
) ENGINE=InnoDB $charset;",
 "CREATE TABLE {$p}c2_import_audit (
 id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
 research_item bigint(20) unsigned NOT NULL,
 source_hash char(64) NOT NULL,
 decision varchar(24) NOT NULL,
 code varchar(64) NOT NULL,
 detail longtext NOT NULL,
 actor varchar(64) NOT NULL,
 created bigint(20) unsigned NOT NULL,
 PRIMARY KEY  (id),
 KEY candidate (research_item,source_hash,created)
) ENGINE=InnoDB $charset;",
 "CREATE TABLE {$p}c2_import_summaries (
 local_day varchar(10) NOT NULL,
 event_json text NOT NULL,
 created bigint(20) unsigned NOT NULL,
 PRIMARY KEY  (local_day)
) ENGINE=InnoDB $charset;"]);
 }
 public static function registered(array $job): bool {
  global $wpdb;if(!isset($wpdb)){return false;}$p=$wpdb->prefix.'cdca_';
  // Old installations fail closed without a table or forged flags in a legacy brief.
  if($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($p.'c2_imports')))!==$p.'c2_imports'){return false;}
  $row=$wpdb->get_row($wpdb->prepare("SELECT job_id,source_hash,research_item FROM {$p}c2_imports WHERE job_id=%d",$job['id']),ARRAY_A);
  return $row&&(int)$row['research_item']===(int)$job['research_item']&&hash_equals($row['source_hash'],$job['source_hash']);
 }
 public static function researchPermitted(array $job): bool {
  global $wpdb;$p=$wpdb->prefix.'cdra_';$r=$wpdb->get_row($wpdb->prepare("SELECT active,editorial_status FROM {$p}items WHERE id=%d",$job['research_item']),ARRAY_A);
  if(!$r||(int)$r['active']!==1||in_array($r['editorial_status'],['rejected','archived'],true)){return false;}
  $meta=$wpdb->prefix.'cdca_c2_import_members';if($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($meta)))===$meta){$members=$wpdb->get_results($wpdb->prepare("SELECT * FROM {$meta} WHERE job_id=%d",$job['id']),ARRAY_A);foreach($members as $m){$state=$wpdb->get_row($wpdb->prepare("SELECT active,editorial_status FROM {$p}items WHERE id=%d",$m['research_item']),ARRAY_A);if(!$state||(int)$state['active']!==1||in_array($state['editorial_status'],['rejected','archived'],true)){return false;}$e=cdca_research_evidence((int)$m['research_item'],false);if(!hash_equals($m['source_hash'],$e['source_hash'])){return false;}}}return true;
 }
 public function lock(callable $f): mixed {
  $key='c2_import_'.substr(hash('sha256',$this->s->p),0,32);$got=$this->s->db->get_var($this->s->db->prepare('SELECT GET_LOCK(%s,0)',$key));if((string)$got==='0'){throw new CDCA_C2_Auto_Busy('AUTO_IMPORT_BUSY');}CDCA_C2_Auto_Error::need((string)$got==='1','CAPACITY_UNAVAILABLE');
  try{return $f();}finally{$this->s->db->get_var($this->s->db->prepare('SELECT RELEASE_LOCK(%s)',$key));}
 }
 public function control(bool $lock=false): array {
  $r=$this->s->db->get_row("SELECT * FROM {$this->s->p}c2_import_control WHERE id=1".($lock?' FOR UPDATE':''),ARRAY_A);CDCA_C2_Auto_Error::need($r!==null,'CAPACITY_UNAVAILABLE');
  CDCA_C2_Auto_Error::need(in_array((int)$r['enabled'],[0,1],true)&&(int)$r['daily_limit']>=1&&(int)$r['daily_limit']<=CDCA_C2_Auto_Policy::data()['daily_max']&&preg_match('/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/D',$r['summary_time'])===1,'CAPACITY_UNAVAILABLE');return $r;
 }
 private function audit(int $item,string $hash,string $decision,string $code,array $detail=[],string $actor='c2-auto-import'): int {
  $detail['identity_revision']=CDCA_C2_Identity_Policy::policy()['revision'];$detail['source_revision']=CDCA_C2_Identity_Policy::data('source-domains')['policy'];CDCA_C2_Auto_Error::need(strlen(cdca_json($detail))<=200000,'JOB_TOO_LARGE');
  CDCA_C2_Auto_Error::need($this->s->db->insert($this->s->p.'c2_import_audit',['research_item'=>$item,'source_hash'=>$hash,'decision'=>$decision,'code'=>$code,'detail'=>cdca_json($detail),'actor'=>$actor,'created'=>$this->s->now()])!==false,'DATABASE_UNAVAILABLE');return (int)$this->s->db->insert_id;
 }
 public function configure(bool $enabled,int $limit,string $summary,int $revision,string $actor): array {
  CDCA_C2_Auto_Error::need(cdca_stage()&&current_user_can('manage_options'),'EDITOR_FORBIDDEN');
  CDCA_C2_Auto_Error::need($limit>=1&&$limit<=CDCA_C2_Auto_Policy::data()['daily_max']&&preg_match('/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/D',$summary)===1,'INVALID_SCHEMA');
  return $this->s->tx(function()use($enabled,$limit,$summary,$revision,$actor){$old=$this->control(true);CDCA_C2_Auto_Error::need((int)$old['revision']===$revision,'INPUT_CHANGED');$next=['enabled'=>(int)$enabled,'daily_limit'=>$limit,'summary_time'=>$summary,'revision'=>$revision+1,'updated'=>$this->s->now()];CDCA_C2_Auto_Error::need($this->s->db->update($this->s->p.'c2_import_control',$next,['id'=>1,'revision'=>$revision])===1,'DATABASE_UNAVAILABLE');$this->audit(0,str_repeat('0',64),'configure','OWNER_CONFIGURATION',['before'=>$old,'after'=>$next],$actor);if(!$enabled){self::discardPendingSummaries();}return $this->control();});
 }
 public function remaining(): int {$c=$this->control();$day=CDCA_C2_Auto_Policy::day($this->s->now());$used=(int)$this->s->db->get_var($this->s->db->prepare("SELECT COUNT(*) FROM {$this->s->p}c2_imports WHERE local_day=%s AND research_item>0",$day['date']));return max(0,(int)$c['daily_limit']-$used);}
 public function duplicate(array $target,string $subject='',int $exclude=0): bool {
  $key=CDCA_C2_Auto_Policy::key($target,$subject);$since=$this->s->now()-86400*CDCA_C2_Auto_Policy::data()['dedup_days'];$db=$this->s->db;$p=$this->s->p;
  $memberTable=$p.'c2_import_members';if($target['cve']!==null&&$db->get_var($db->prepare('SHOW TABLES LIKE %s',$db->esc_like($memberTable)))===$memberTable){$pk=CDCA_C2_Identity_Policy::key($target['vendor'],$target['product']);if($db->get_var($db->prepare("SELECT job_id FROM {$memberTable} WHERE cve=%s AND product_sha256=%s AND created>%d AND job_id<>%d LIMIT 1",$target['cve'],$pk,$since,$exclude))){return true;}}
  if($db->get_var($db->prepare("SELECT id FROM {$p}c2_imports WHERE identity_key=%s AND created>%d AND job_id<>%d LIMIT 1",$key,$since,$exclude))){return true;}
  $jobs=$db->get_results($db->prepare("SELECT id,brief FROM {$p}jobs WHERE is_test=0 AND created>%d AND id<>%d ORDER BY id LIMIT 1000",$since,$exclude),ARRAY_A);
  foreach($jobs as $job){$input=$db->get_var($db->prepare("SELECT input_json FROM {$p}c2_snapshots WHERE job_id=%d ORDER BY revision DESC LIMIT 1",$job['id']));$in=$input?json_decode($input,true):null;$t=$in['evidence_snapshot']['scope']['target']??null;
   if($t){try{if(hash_equals($key,CDCA_C2_Auto_Policy::key($t,$in['evidence_snapshot']['topic']['subject_key']??''))){return true;}}catch(Throwable $e){/* Unknown target is handled by the conservative CVE fallback. */}}
   $brief=json_decode($job['brief'],true);$cves=$brief['evidence']['cves']??[];if(!$t&&$target['cve']!==null&&in_array($target['cve'],$cves,true)){return true;}
  }return false;
 }
 /** What the card of a repeat says, or null for a topic that was not told yet. */
 private function repeated(array $target,string $subject,?array $group): ?array {if($this->duplicate($target,$subject)){return [];}$same=$this->sameDay($target,$group);return $same===null?null:['same_product_same_day'=>$same];}
 /** Called while serialized; transaction contains v1 creation and full freeze, never HTTP. */
 public function create(array $e,array $target,callable $compile,string $subject=''): array {
  CDCA_C2_Auto_Error::need($this->s instanceof CDCA_C2_Store,'CAPACITY_UNAVAILABLE');
  CDCA_C2_Auto_Error::need((int)$this->control()['enabled']===1&&$this->remaining()>0,'IMPORT_DISABLED_OR_QUOTA');CDCA_C2_Auto_Error::need(!$this->duplicate($target,$subject),'DUPLICATE_14_DAYS');$created=false;$assessment=null;
  $id=$this->s->create($e,'news',false,'c2-auto-import',function(int $id)use($e,$target,$compile,$subject,&$created,&$assessment){
   $lockedControl=$this->control(true);CDCA_C2_Auto_Error::need((int)$lockedControl['enabled']===1&&$this->remaining()>0,'IMPORT_DISABLED_OR_QUOTA');CDCA_C2_Auto_Error::need(!$this->duplicate($target,$subject,$id),'DUPLICATE_14_DAYS');
   $assessment=['policy'=>'c2-auto-import/1','assessment_mode'=>'automatic','decision'=>'pending'];
   CDCA_C2_Auto_Error::need($this->s->db->insert($this->s->p.'c2_imports',['job_id'=>$id,'research_item'=>$e['research_item'],'identity_key'=>CDCA_C2_Auto_Policy::key($target,$subject),'source_hash'=>$e['source_hash'],'created'=>$this->s->now(),'local_day'=>CDCA_C2_Auto_Policy::day($this->s->now())['date'],'assessment'=>cdca_json($assessment)])!==false,'DATABASE_UNAVAILABLE');
   $job=$this->s->read($id);$job['status']='queued';$job['revision']=2;$built=$compile($job);$input=$built['input'];$assessment=$built['assessment'];
   $this->admitted($id,$job,$target,$subject,$input,$assessment,$this->s->now());$this->s->transition($id,'queued',1,'c2-auto-import');$job=$this->s->read($id);
   $this->s->freeze($id,$input,cdca_hash(cdca_job_brief($job)),'c2-auto-import',false,$built['audit']);
   CDCA_C2_Auto_Error::need($this->s->db->update($this->s->p.'c2_imports',['assessment'=>cdca_json($assessment)],['job_id'=>$id])!==false,'DATABASE_UNAVAILABLE');$this->audit((int)$e['research_item'],$e['source_hash'],'article','FROZEN',['job_id'=>$id,'assessment'=>$assessment]);$this->s->event($id,'auto_imported','queued','queued','c2-auto-import');$created=true;
  });
  CDCA_C2_Auto_Error::need($created,'DUPLICATE_EXISTING_JOB');return ['job_id'=>$id,'assessment'=>$assessment];
 }
 /** Inside the transaction of a new or a rewritten job: the compiled input is an article about this target, its members are written down, the brief may be generated. */
 private function admitted(int $id,array $job,array $target,string $subject,stdClass $input,array $assessment,int $since): void {
   CDCA_C2_Auto_Error::need(($assessment['decision']??null)==='article'&&in_array($input->brief->schema,['cyberdat-content-worker-brief/2.4','cyberdat-content-worker-brief/2.5'],true)&&$input->brief->allowed_format==='news_story','ARTICLE_EVIDENCE_INSUFFICIENT');
   CDCA_C2_Auto_Error::need(CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($target))===CDCA_C2_JSON::canonical($input->evidence_snapshot->scope->target)&&($target['cve']!==null||$subject===$input->evidence_snapshot->topic->subject_key),'INPUT_CHANGED');
   if(isset($input->evidence_snapshot->bulletin_group)){$g=$input->evidence_snapshot->bulletin_group;foreach($g->members as $m){CDCA_C2_Auto_Error::need($this->s->db->insert($this->s->p.'c2_import_members',['job_id'=>$id,'research_item'=>$m->research_id,'cve'=>$m->cve,'source_hash'=>$m->source_hash,'product_sha256'=>$g->product_sha256,'bulletin_group_sha256'=>$g->bulletin_group_sha256,'created'=>$since])!==false,'DATABASE_UNAVAILABLE');}}
   $legacy=cdca_job_brief($job);$legacy['sufficiency']['generation_allowed']=true;$legacy['sufficiency']['allowed_format']='news_brief';$legacy['sufficiency']['status']='sufficient';$legacy['sufficiency']['reasons'][]='Full automatic scoped 2.4 validation completed before queue transition.';$this->s->write($id,['brief'=>cdca_json($legacy)]);
 }
 /** Reads the sources of a planned topic and binds the verified bulletins to it. */
 private function enrich(array $e,string $hash,array $target,array $plan,CDCA_C2_Identity_Registry $registry,?callable $collect,array &$diagnostic): array {
  $id=(int)$e['research_item'];$legacy=cdca_brief($e,'news',false);$legacy['c2_identity']=$plan['identities'];$legacy['c2_excluded_products']=$plan['excluded_products'];if($plan['group']){$legacy['c2_group']=$plan['group'];}
  $admission=fn()=>$this->reserveRequest($id,$hash);CDCA_C2_Story_Enrichment::forget();$artifact=($collect??static fn($legacy,$target,$config,$admit)=>CDCA_C2_Story_Enrichment::collect(0,$legacy,$target,$config,null,$admit))($legacy,$target,$this->s->config,$admission);$diagnostic['enrichment_errors']=$artifact['payload']['errors']??[];if($collect===null){$this->audit($id,$hash,'pending','BULLETIN_SOURCES',['sources'=>array_slice(CDCA_C2_Story_Enrichment::journal(),0,12)]);}$attached=CDCA_C2_Identity_Runtime::attachVerifiedBulletins($legacy,$artifact,0,$this->s->config,$id);$diagnostic['identities']=$attached['c2_identity'];foreach($attached['c2_identity'] as $identity){$this->s->tx(fn()=>$registry->store($identity));}return $attached;
 }
 /**
  * The page this topic was planned with was read and says nothing about one of its CVEs: it is no bulletin of that CVE. The topics are
  * planned again without it, once, in the same pass; what was read already comes from the cache. The members that waited for this group are looked at again.
  */
 public static function replanned(array &$plan,CDCA_C2_Identity_Batch &$batch,callable $rows,array $e,array $raw): bool {
  $g=$plan['group'];if($g===null||!CDCA_C2_Identity_Runtime::quiet(CDCA_C2_Story_Enrichment::journal(),$g['bulletin_url'],$g['cves'])){return false;}$batch=new CDCA_C2_Identity_Batch($rows());$plan=$batch->plan($e,$raw);return true;
 }
 /**
  * Two topics about one product that CISA added on one day and that share no bulletin are one story: the second is a repeat (owner, 2 January 2027).
  * Returns the earlier job, or null.
  */
 public function sameDay(array $target,?array $group): ?array {
  if($target['cve']===null){return null;}$db=$this->s->db;$p=$this->s->p;$V=CDCA_C2_Identity_Policy::class;$name=static fn($t)=>$V::norm((string)$t['vendor'])."\0".$V::plainName((string)$t['product'],[(string)$t['vendor']]);$since=$this->s->now()-86400*CDCA_C2_Auto_Policy::data()['dedup_days'];$day=null;
  foreach(array_column($db->get_results($db->prepare("SELECT job_id FROM {$p}c2_imports WHERE research_item>0 AND created>%d ORDER BY job_id LIMIT 500",$since),ARRAY_A),'job_id') as $job){
   $input=$db->get_var($db->prepare("SELECT input_json FROM {$p}c2_snapshots WHERE job_id=%d ORDER BY revision DESC LIMIT 1",$job));$snapshot=$input?(json_decode($input,true)['evidence_snapshot']??[]):[];$t=$snapshot['scope']['target']??null;if(!is_array($t)||($t['cve']??null)===null||$name($t)!==$name($target)){continue;}
   if($group!==null&&($snapshot['bulletin_group']['bulletin_url']??null)===$group['bulletin_url']){continue;}
   $dates=$this->topicDates([$t['cve'],$target['cve']]);$a=$dates[$t['cve']]??null;$b=$dates[$target['cve']]??null;if($a!==null&&$b!==null&&$a['basis']==='kev'&&$b['basis']==='kev'&&$a['at']!==null&&$a['at']===$b['at']){return ['job_id'=>(int)$job,'cve'=>$t['cve'],'product'=>$t['product'],'kev_date'=>gmdate('Y-m-d',$a['at'])];}
  }return null;
 }
 /** The import on the store of the protocol this topic needs: a bulletin group is 2.5. */
 private function creator(?array $group): self {return $group?new self(new CDCA_C2_Store($this->s->config,CDCA_C2_Schema::group(),$this->s->facts,$this->s->db,$this->s->p,fn()=>$this->s->now())):$this;}
 private function compiler(array $attached,array $target,array $topic): callable {return function($job)use($attached,$target,$topic){$uuid=wp_generate_uuid4();$plan=CDCA_C2_Auto_Plan::prepare($attached,$target,$job,$this->s->config,$this->s->facts,$uuid,$this->s->now(),$topic);if($plan['prepared']===null){throw new CDCA_C2_Auto_Card($plan['assessment']);}$prepared=$plan['prepared'];$input=CDCA_C2_Input::build($job,$prepared,$this->s->config,$this->s->schema,$this->s->facts,$uuid,$this->s->now(),$prepared['c2_scope']['annotations']);return ['input'=>$input,'assessment'=>$plan['assessment'],'audit'=>['manifest'=>$prepared['c2_scope']['audit'],'original_input_json'=>$prepared['c2_scope']['audit_input_json']]];};}
 /**
  * The same steps as tick() for an article that exists and is to be written again from changed sources: same topic, same members, no
  * place of the day's limit. $commit($store,$freeze) runs in the transaction; it queues the job under its next revision and calls $freeze.
  */
 public function recollect(array $job,callable $commit,?callable $collect=null): void {
  CDCA_C2_Auto_Error::need($this->s instanceof CDCA_C2_Store,'CAPACITY_UNAVAILABLE');CDCA_C2_Vendor::pid('A local service received a security bulletin.');$db=$this->s->db;$p=$this->s->p;$id=(int)$job['id'];$item=(int)$job['research_item'];
  $import=$db->get_row($db->prepare("SELECT * FROM {$p}c2_imports WHERE job_id=%d",$id),ARRAY_A);CDCA_C2_Auto_Error::need($import&&$item>0&&(int)$import['research_item']===$item,'rewrite_manual');
  $members=array_map('intval',array_column($db->get_results($db->prepare("SELECT research_item FROM {$p}c2_import_members WHERE job_id=%d",$id),ARRAY_A),'research_item'));$ids=array_values(array_unique(array_merge([$item],$members)));
  $rows=$db->get_results($db->prepare("SELECT id,source,payload,content_hash,active,kev_confirmed FROM {$db->prefix}cdra_items WHERE active=1 AND editorial_status NOT IN ('rejected','archived') AND id IN (".implode(',',array_fill(0,count($ids),'%d')).") ORDER BY id",...$ids),ARRAY_A);CDCA_C2_Auto_Error::need(!$db->last_error,'DATABASE_UNAVAILABLE');
  $own=array_values(array_filter($rows,static fn($r)=>(int)$r['id']===$item));CDCA_C2_Auto_Error::need((bool)$own,'REWRITE_RESEARCH_REFUSED');$raw=json_decode($own[0]['payload'],true,64,JSON_THROW_ON_ERROR);$raw['source']=$own[0]['source'];CDCA_C2_Auto_Error::need(!self::digest($raw),'REWRITE_TOPIC_CHANGED');
  $e=cdca_research_evidence($item,false);$hash=$e['source_hash'];$source=$e;CDCA_C2_Identity_Runtime::recall($this->s->now());$batch=new CDCA_C2_Identity_Batch($rows);$plan=$batch->plan($e,$raw);$target=$plan['target'];$e=$plan['evidence'];$topic=CDCA_C2_Auto_Plan::topic($e,$raw,$target);$diagnostic=['job_id'=>$id,'target'=>$target,'topic'=>$topic,'identities'=>$plan['identities'],'group'=>$plan['group']];
  CDCA_C2_Auto_Error::need(hash_equals($import['identity_key'],CDCA_C2_Auto_Policy::key($target,$topic['subject_key'])),'REWRITE_TOPIC_CHANGED');CDCA_C2_Auto_Error::need(!$this->duplicate($target,$topic['subject_key'],$id),'DUPLICATE_14_DAYS');
  $registry=new CDCA_C2_Identity_Registry($this->s);foreach($plan['identities'] as $identity){$this->s->tx(fn()=>$registry->store($identity));}$this->audit($item,$hash,'pending','REWRITE_STARTED',['job_id'=>$id]);$e['subject']=$target['cve']??$target['product'];
  try{$attached=$this->enrich($e,$hash,$target,$plan,$registry,$collect,$diagnostic);$creator=$this->creator($plan['group']);
   $creator->s->tx(static fn()=>$commit($creator->s,static function()use($creator,$id,$e,$target,$topic,$import,$attached){$creator->replace($id,$e,$target,$topic['subject_key'],(int)$import['created'],$creator->compiler($attached,$target,$topic));}));
  }catch(Throwable $error){$this->audit($item,$hash,'card',CDCA_C2_Auto_Trace::code($error,'REWRITE_SYSTEM'),$error instanceof CDCA_C2_Auto_Card?$diagnostic+['assessment'=>$error->assessment]:$diagnostic);throw $error;}
 }
 /** Inside the transaction, the job is queued already: its material and its frozen input become the new ones. Earlier snapshots stay. */
 private function replace(int $id,array $e,array $target,string $subject,int $since,callable $compile): void {
  $db=$this->s->db;$p=$this->s->p;$job=$this->s->read($id,true);$key=cdca_hash([$e['topic_id'],$job['template'],$e['source_hash'],false]);CDCA_C2_Auto_Error::need(!$db->get_var($db->prepare("SELECT id FROM {$p}jobs WHERE job_key=%s AND id<>%d",$key,$id)),'DUPLICATE_EXISTING_JOB');
  $this->s->write($id,['job_key'=>$key,'topic_id'=>$e['topic_id'],'source_hash'=>$e['source_hash'],'brief'=>cdca_json(cdca_brief($e,$job['template'],false))]);CDCA_C2_Auto_Error::need($db->update($p.'c2_imports',['source_hash'=>$e['source_hash']],['job_id'=>$id])!==false&&$db->query($db->prepare("DELETE FROM {$p}c2_import_members WHERE job_id=%d",$id))!==false,'DATABASE_UNAVAILABLE');
  $job=$this->s->read($id);$built=$compile($job);$input=$built['input'];CDCA_C2_Auto_Error::need($input->brief->schema===CDCA_C2_Rewrite::BRIEF,'REWRITE_FORMAT_OLD');$this->admitted($id,$job,$target,$subject,$input,$built['assessment'],$since);
  $this->s->freeze($id,$input,cdca_hash(cdca_job_brief($this->s->read($id))),'c2-auto-import',false,$built['audit']);CDCA_C2_Auto_Error::need($db->update($p.'c2_imports',['assessment'=>cdca_json($built['assessment'])],['job_id'=>$id])!==false,'DATABASE_UNAVAILABLE');$this->audit((int)$e['research_item'],$e['source_hash'],'article','REWRITE_FROZEN',['job_id'=>$id,'assessment'=>$built['assessment']]);
 }
 /** A news item about several CVEs (CISA "Adds 22 Known Exploited Vulnerabilities", an ICS round-up) has no single subject; its CVEs arrive as their own KEV and NVD records. */
 public static function digest(array $raw):bool {return !in_array($raw['source']??'',['kev','nvd'],true)&&count(array_unique($raw['cve_ids']??[]))>1;}
 private function lastAudit(int $id,string $hash):?array {return $this->s->db->get_row($this->s->db->prepare("SELECT decision,code,created,detail FROM {$this->s->p}c2_import_audit WHERE research_item=%d AND source_hash=%s ORDER BY id DESC LIMIT 1",$id,$hash),ARRAY_A)?:null;}
 public function recentCard(?array $last):bool {
  if(!$last||$last['decision']!=='card'||(int)$last['created']+86400<=$this->s->now()||(($last['code']??'')==='CNA_WAITS_FOR_WORKER'&&CDCA_C2_CNA::ready()!==[])){return false;}$detail=json_decode($last['detail']??'{}',true);return ($detail['identity_revision']??null)===CDCA_C2_Identity_Policy::policy()['revision']&&($detail['source_revision']??null)===CDCA_C2_Identity_Policy::data('source-domains')['policy'];
 }
 /** Attempts under the rules in force. A new revision of the identity policy looks at every refused topic again; the old rows stay in the journal. */
 public function retryState(int $item,string $hash):array {
  $db=$this->s->db;$p=$this->s->p;$reset=(int)$db->get_var($db->prepare("SELECT COALESCE(MAX(id),0) FROM {$p}c2_import_audit WHERE research_item=%d AND source_hash=%s AND code='ENRICHMENT_RETRY_RESET'",$item,$hash));
  $r=$db->get_row($db->prepare("SELECT COUNT(*) AS n,MAX(created) AS latest FROM {$p}c2_import_audit a WHERE research_item=%d AND source_hash=%s AND code='ENRICHMENT_STARTED' AND id>%d AND JSON_UNQUOTE(JSON_EXTRACT(a.detail,'$.identity_revision'))=%s AND NOT EXISTS (SELECT 1 FROM {$p}c2_import_audit e WHERE e.research_item=a.research_item AND e.source_hash=a.source_hash AND e.decision='system_error' AND JSON_EXTRACT(e.detail,'$.started_id')=a.id)",$item,$hash,$reset,CDCA_C2_Identity_Policy::policy()['revision']),ARRAY_A);return ['n'=>(int)$r['n'],'latest'=>(int)$r['latest'],'reset_id'=>$reset];
 }
 public function resetEnrichment(int $item,string $reason,string $actor):array {
  CDCA_C2_Auto_Error::need(cdca_stage()&&current_user_can('manage_options'),'EDITOR_FORBIDDEN');CDCA_C2_Auto_Error::need($item>0&&strlen(trim($reason))>=10&&strlen($reason)<=500,'INVALID_SCHEMA');
  return $this->lock(function()use($item,$reason,$actor){$e=cdca_research_evidence($item,false);$previous=$this->retryState($item,$e['source_hash']);$this->audit($item,$e['source_hash'],'operator','ENRICHMENT_RETRY_RESET',['previous'=>$previous,'reason'=>cdca_evidence_text($reason,500),'http_budget_reset'=>false,'old_history_preserved'=>true],$actor);return ['research_item'=>$item,'source_hash'=>$e['source_hash'],'before'=>$previous,'after'=>$this->retryState($item,$e['source_hash']),'http_budget_reset'=>false];});
 }
 public function reserveRequest(int $item,string $hash): void {
  $n=(int)$this->s->db->get_var($this->s->db->prepare("SELECT COUNT(*) FROM {$this->s->p}c2_import_audit WHERE research_item=%d AND source_hash=%s AND code='HTTP_REQUEST_STARTED' AND JSON_UNQUOTE(JSON_EXTRACT(detail,'$.identity_revision'))=%s",$item,$hash,CDCA_C2_Identity_Policy::policy()['revision']));
  CDCA_C2_Error::need($n<6,'CAPACITY_UNAVAILABLE');$this->audit($item,$hash,'pending','HTTP_REQUEST_STARTED');
 }
 /** Fresh topics, the newest first. What is refused for its age is in topics()['refused']. */
 public function candidates(): array {return $this->topics()['fresh'];}
 /**
  * How old a topic is, is the age of the event, not of the record that brought it: a KEV entry counts from the day CISA added it, any
  * other CVE from its first official publication. An article of today about a CVE that CISA listed in July is a topic of July.
  */
 public function topics(): array {
  $db=$this->s->db;$p=$db->prefix.'cdra_';$now=$this->s->now();$since=intdiv($now,86400)*86400-86400*CDCA_C2_Auto_Policy::data()['candidate_age_days'];$out=['fresh'=>[],'refused'=>[]];
  // Research SELECT only. Original publication time, not a recently re-seen old feed item.
  $rows=$db->get_results($db->prepare("SELECT id,source,payload,content_hash,active,kev_confirmed FROM {$p}items WHERE active=1 AND editorial_status NOT IN ('rejected','archived') AND first_seen>=%d ORDER BY kev_confirmed DESC,first_seen DESC,id DESC LIMIT 300",$since),ARRAY_A);CDCA_C2_Auto_Error::need(!$db->last_error,'DATABASE_UNAVAILABLE');$cves=[];
  foreach($rows as $i=>$row){$raw=json_decode($row['payload'],true,64,JSON_THROW_ON_ERROR);$own=strtotime((string)($raw['published']??''))?:null;if($own!==null&&($own<$since||$own>$now+300)){unset($rows[$i]);continue;}$rows[$i]+=['own'=>$own,'cves'=>array_values(array_unique($raw['cve_ids']??[]))];if(count($rows[$i]['cves'])===1){$cves[$rows[$i]['cves'][0]]=true;}}
  $dates=$this->topicDates(array_keys($cves));
  foreach($rows as $row){
   $cve=count($row['cves'])===1?$row['cves'][0]:null;$date=$cve===null?['basis'=>'publication','at'=>$row['own']]:($dates[$cve]??['basis'=>'none','at'=>null]);
   if($cve!==null&&(int)$row['kev_confirmed']&&$date['basis']!=='kev'){$date=['basis'=>'kev','at'=>null];}
   unset($row['cves'],$row['own']);$row['published_epoch']=$date['at'];$row['date_basis']=$date['basis'];
   if($date['at']===null){$out['refused'][]=['row'=>$row,'code'=>'TOPIC_NO_DATE'];}elseif($date['at']<$since||$date['at']>$now+300){$out['refused'][]=['row'=>$row,'code'=>'TOPIC_TOO_OLD'];}else{$out['fresh'][]=$row;}
  }
  // CISA gives a day and no hour, so days are compared first; within one day confirmed attacks come before the rest.
  usort($out['fresh'],static fn($a,$b)=>(intdiv($b['published_epoch'],86400)<=>intdiv($a['published_epoch'],86400))?:((int)$b['kev_confirmed']<=>(int)$a['kev_confirmed'])?:($b['published_epoch']<=>$a['published_epoch'])?:((int)$a['id']<=>(int)$b['id']));return $out;
 }
 /** CVE => day CISA added it, else its first official publication in Research. A listed CVE without that day has no date: the date of another record is not put in its place. */
 private function topicDates(array $cves): array {
  $db=$this->s->db;$p=$db->prefix.'cdra_';$sources=CDCA_C2_Auto_Policy::data()['topic_date_sources'];$out=[];
  foreach(array_chunk($cves,100) as $part){
   $rows=$db->get_results($db->prepare("SELECT c.cve,i.source,JSON_UNQUOTE(JSON_EXTRACT(i.payload,'$.cisa_original.dateAdded')) AS added,JSON_UNQUOTE(JSON_EXTRACT(i.payload,'$.published')) AS published FROM {$p}cves c JOIN {$p}items i ON i.id=c.item_id WHERE i.active=1 AND c.cve IN (".implode(',',array_fill(0,count($part),'%s')).") AND i.source IN (".implode(',',array_fill(0,count($sources)+1,'%s')).")",...$part,...['kev',...$sources]),ARRAY_A);CDCA_C2_Auto_Error::need(!$db->last_error,'DATABASE_UNAVAILABLE');
   foreach($rows as $r){
    $kev=$r['source']==='kev';$text=(string)($kev?$r['added']:$r['published']);$at=preg_match($kev?'/^\d{4}-\d{2}-\d{2}$/D':'/^\d{4}-\d{2}-\d{2}/',$text)?(strtotime($kev?$text.' UTC':$text)?:null):null;$old=$out[$r['cve']]??null;
    if($kev){$out[$r['cve']]=['basis'=>'kev','at'=>$at];}elseif(($old['basis']??'')!=='kev'&&$at!==null&&($old===null||$at<$old['at'])){$out[$r['cve']]=['basis'=>'official','at'=>$at];}
   }
  }
  return $out;
 }
 /** Said once for a record, with the date that decided. It is no card: once CISA or NVD give the date, the record is read at once. */
 private function refuse(array $refused): void {
  foreach($refused as ['row'=>$row,'code'=>$code]){if(($this->lastAudit((int)$row['id'],$row['content_hash'])['code']??null)!==$code){$this->audit((int)$row['id'],$row['content_hash'],'skipped',$code,['basis'=>$row['date_basis'],'topic_date'=>$row['published_epoch']===null?null:gmdate('Y-m-d',$row['published_epoch']),'age_days'=>CDCA_C2_Auto_Policy::data()['candidate_age_days']]);}}
 }
 public function tick(bool $dry=false,?callable $read=null,?callable $collect=null): array {
  return $this->lock(function()use($dry,$read,$collect){CDCA_C2_Auto_Trace::context(null,null,'control');$c=$this->control();if(!(int)$c['enabled']){return ['enabled'=>false,'created'=>[],'scanned'=>0];}CDCA_C2_Auto_Error::need($this->s instanceof CDCA_C2_Store,'CAPACITY_UNAVAILABLE');$created=[];$cards=[];$systemErrors=[];$enriched=0;$scanned=0;CDCA_C2_Auto_Trace::context(null,null,'pid_preflight');try{CDCA_C2_Vendor::pid('A local service received a security bulletin.');}catch(CDCA_C2_PID_Infrastructure $e){$error=CDCA_C2_Auto_Trace::error($e);if(!$dry){$this->audit(0,str_repeat('0',64),'system_error',$error['code']);}return ['enabled'=>true,'created'=>[],'cards'=>[],'enriched'=>0,'scanned'=>0,'system_errors'=>[$error]];}
   $topics=$this->topics();$candidateRows=$topics['fresh'];if(!$dry){$this->refuse($topics['refused']);}CDCA_C2_Identity_Runtime::recall($this->s->now());$batch=new CDCA_C2_Identity_Batch($candidateRows);$absorbed=[];foreach($candidateRows as $row){if($this->remaining()<=0||$enriched>=2||$scanned>=CDCA_C2_Auto_Policy::data()['scan_limit']){break;}$id=(int)$row['id'];if(isset($absorbed[$id])){continue;}CDCA_C2_Auto_Trace::context($id,null,'research_evidence');$diagnostic=[];$startedId=null;$hash=$row['content_hash'];$reviewed=false;
    // Refusals known before the evidence is read are kept under the item's own hash: said once, not on every pass.
    $seen=$this->lastAudit($id,$hash);$head=json_decode($row['payload'],true,64,JSON_THROW_ON_ERROR);$head['source']=$row['source'];
    if(self::digest($head)){if(($seen['code']??null)!=='MULTI_CVE_DIGEST'){$cards[]=['research_item'=>$id,'code'=>'MULTI_CVE_DIGEST'];if(!$dry){$this->audit($id,$hash,'card','MULTI_CVE_DIGEST',['cves'=>array_slice(array_values(array_unique($head['cve_ids'])),0,50)]);}}continue;}
    if($this->recentCard($seen)){continue;}try{$e=($read??static fn($id)=>cdca_research_evidence($id,false))($id);$hash=$e['source_hash'];
    $past=$this->retryState($id,$hash);if((int)$past['n']>=3||((int)$past['n']>0&&(int)$past['latest']+300*2**((int)$past['n']-1)>$this->s->now())){continue;}
    // Cached, fully verified responses spend no HTTP budget. reserveRequest still blocks the seventh actual request.
    $last=$this->lastAudit($id,$hash);if($this->recentCard($last)&&((int)$past['n']===0||$last['code']==='DUPLICATE_14_DAYS')){continue;}++$scanned;$reviewed=true;
    $raw=json_decode($row['payload'],true,64,JSON_THROW_ON_ERROR);$raw['source']=$row['source'];$source=$e;$planBatch=$batch->plan($e,$raw);$target=$planBatch['target'];$e=$planBatch['evidence'];$diagnostic['identities']=$planBatch['identities'];$diagnostic['group']=$planBatch['group'];$registry=new CDCA_C2_Identity_Registry($this->s);if(!$dry){foreach($planBatch['identities'] as $identity){$this->s->tx(fn()=>$registry->store($identity));}}$topic=CDCA_C2_Auto_Plan::topic($e,$raw,$target);$diagnostic+=['target'=>$target,'topic'=>$topic];if(($twice=$this->repeated($target,$topic['subject_key'],$planBatch['group']))!==null){$cards[]=['research_item'=>$id,'code'=>'DUPLICATE_14_DAYS'];if(!$dry){$this->audit($id,$hash,'card','DUPLICATE_14_DAYS',$twice);}continue;}
     CDCA_C2_Auto_Error::need(!CDCA_C2_CNA::waitsFor($planBatch['group'],(string)$target['vendor']),'CNA_WAITS_FOR_WORKER');
     if($dry){$cards[]=['research_item'=>$id,'code'=>'REQUIRES_FULL_FREEZE','target'=>$target];continue;}
     $startedId=$this->audit($id,$hash,'pending','ENRICHMENT_STARTED');++$enriched;CDCA_C2_Auto_Trace::context($id,null,'enrichment');$e['subject']=$target['cve']??$target['product'];
     $attached=null;$failed=null;try{$attached=$this->enrich($e,$hash,$target,$planBatch,$registry,$collect,$diagnostic);}catch(CDCA_C2_Auto_Error|CDCA_C2_Error $x){$failed=$x;}
     $before=$planBatch['group'];if(self::replanned($planBatch,$batch,static fn()=>$candidateRows,$source,$raw)){
      foreach($before['members'] as $m){if($m['research_id']!==$id){$this->audit($m['research_id'],$m['source_hash'],'pending','GROUP_CHANGED',['silent_page'=>$before['bulletin_url'],'cve'=>$m['cve']]);}}
      $target=$planBatch['target'];$e=$planBatch['evidence'];$diagnostic=['silent_page'=>$before['bulletin_url'],'identities'=>$planBatch['identities'],'group'=>$planBatch['group'],'target'=>$target,'topic'=>$topic=CDCA_C2_Auto_Plan::topic($e,$raw,$target)];if(($twice=$this->repeated($target,$topic['subject_key'],$planBatch['group']))!==null){$cards[]=['research_item'=>$id,'code'=>'DUPLICATE_14_DAYS'];$this->audit($id,$hash,'card','DUPLICATE_14_DAYS',$twice);continue;}
      CDCA_C2_Auto_Error::need(!CDCA_C2_CNA::waitsFor($planBatch['group'],(string)$target['vendor']),'CNA_WAITS_FOR_WORKER');$e['subject']=$target['cve']??$target['product'];$failed=null;$attached=$this->enrich($e,$hash,$target,$planBatch,$registry,$collect,$diagnostic);
     }if($failed!==null){throw $failed;}$creator=$this->creator($planBatch['group']);
     $result=$creator->create($e,$target,$creator->compiler($attached,$target,$topic),$topic['subject_key']);$created[]=$result;foreach($planBatch['absorbed'] as $member){$absorbed[$member]=true;}
    }catch(Throwable $error){if(!$reviewed){++$scanned;}if($error instanceof CDCA_C2_PID_Infrastructure||$error instanceof CDCA_C2_Source_Infrastructure||$error instanceof Error||$error instanceof JsonException||($error instanceof CDCA_C2_Auto_Error&&in_array($error->getMessage(),['DATABASE_UNAVAILABLE','CAPACITY_UNAVAILABLE'],true))){$safeError=CDCA_C2_Auto_Trace::error($error);$systemErrors[]=$safeError;if(!$dry){$this->audit($id,$hash,'system_error',$safeError['code'],['started_id'=>$startedId,'retry_charge'=>false]);}continue;}$code=$error->getMessage();if($code==='GROUP_MEMBER_WAITING'){--$scanned;}if(!$dry&&in_array($code,['IDENTITY_UNCERTAIN','PRODUCT_IDENTITY_CONFLICT','MULTIPLE_PRODUCTS','SOURCE_APPLICABILITY_INVALID','SOURCE_REJECTED'],true)){$cves=json_decode($row['payload'],true)['cve_ids']??[];if(count($cves)===1){$identity=CDCA_C2_Identity_Runtime::resolve($cves[0]);$diagnostic['identity']=$identity;$registry=new CDCA_C2_Identity_Registry($this->s);$this->s->tx(fn()=>$registry->disputed($identity));}}
     $safe=CDCA_C2_Auto_Trace::code($error,'AUTO_IMPORT_FAILED');$cards[]=['research_item'=>$id,'code'=>$safe];if(!$dry){$this->audit($id,$hash,'card',$safe,$error instanceof CDCA_C2_Auto_Card?array_merge($diagnostic,['assessment'=>$error->assessment]):$diagnostic);}}
   }
   return ['enabled'=>true,'dry_run'=>$dry,'created'=>$created,'cards'=>$cards,'enriched'=>$enriched,'scanned'=>$scanned,'system_errors'=>$systemErrors];
  });
 }
 public static function spoolRoot(): string {return defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST?($GLOBALS['cdca_auto_summary_spool']??'/nonexistent-isolated-import-summary'):'/var/lib/cyberdat-c2-alerts/import-summary';}
 public static function discardPendingSummaries(): void {
  $root=self::spoolRoot();if(!is_dir($root)||is_link($root)){return;}
  foreach(glob($root.'/*.json') as $path){$id=basename($path,'.json');if(!preg_match('/^[a-f0-9]{64}$/D',$id)||is_link($path)||!is_file($path)||filesize($path)>2048){continue;}$event=json_decode(file_get_contents($path),true);if(($event['kind']??null)==='import_summary'&&($event['id']??null)===$id){CDCA_C2_Auto_Error::need(unlink($path),'CAPACITY_UNAVAILABLE');}}
 }
 public function summary(?callable $spool=null): array {
  return $this->lock(function()use($spool){
   $c=$this->control();if(!(int)$c['enabled']){self::discardPendingSummaries();return ['enabled'=>false];}
   return $this->s->tx(function()use($spool){
    $c=$this->control(true);if(!(int)$c['enabled']){self::discardPendingSummaries();return ['enabled'=>false];}
    $day=CDCA_C2_Auto_Policy::day($this->s->now());$clock=(new DateTimeImmutable('@'.$this->s->now()))->setTimezone(new DateTimeZone('Europe/Berlin'))->format('H:i');if($clock<$c['summary_time']){return ['due'=>false];}
    $db=$this->s->db;$p=$this->s->p;$event=$db->get_var($db->prepare("SELECT event_json FROM {$p}c2_import_summaries WHERE local_day=%s",$day['date']));
    if(!$event){$prev=CDCA_C2_Auto_Policy::day($this->s->now(),-1);$made=(int)$db->get_var($db->prepare("SELECT COUNT(*) FROM {$p}c2_imports WHERE created>=%d AND created<%d",$prev['start'],$prev['end']));$waiting=(int)$db->get_var("SELECT COUNT(*) FROM {$p}jobs WHERE is_test=0 AND status IN ('draft_ready','in_review')");$event=cdca_json(['kind'=>'import_summary','id'=>hash('sha256','c2-import-summary:'.$day['date']),'date'=>$prev['date'],'created'=>$made,'waiting'=>$waiting]);CDCA_C2_Auto_Error::need($db->insert($p.'c2_import_summaries',['local_day'=>$day['date'],'event_json'=>$event,'created'=>$this->s->now()])!==false,'DATABASE_UNAVAILABLE');}
    ($spool??[self::class,'spool'])(json_decode($event,true));return ['due'=>true,'event'=>json_decode($event,true)];
   });
  });
 }

 public static function spool(array $event): void {
  $root=self::spoolRoot();CDCA_C2_Auto_Error::need(is_dir($root)&&!is_link($root)&&is_writable($root),'CAPACITY_UNAVAILABLE');$path=$root.'/'.$event['id'].'.json';CDCA_C2_Auto_Error::need(!is_link($path),'CAPACITY_UNAVAILABLE');if(file_exists($path)){return;}$tmp=$root.'/.summary-'.bin2hex(random_bytes(6));$f=fopen($tmp,'xb');CDCA_C2_Auto_Error::need($f!==false,'CAPACITY_UNAVAILABLE');chmod($tmp,0660);try{$raw=cdca_json($event);CDCA_C2_Auto_Error::need(fwrite($f,$raw)===strlen($raw)&&fflush($f)&&fsync($f),'CAPACITY_UNAVAILABLE');fclose($f);$f=null;CDCA_C2_Auto_Error::need(link($tmp,$path)||file_exists($path),'CAPACITY_UNAVAILABLE');}finally{if(is_resource($f)){fclose($f);}if(is_file($tmp)){unlink($tmp);}}
 }
}
