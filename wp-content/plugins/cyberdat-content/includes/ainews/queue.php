<?php
/**
 * From the candidates to a draft in the Content Queue. The PC asks for work and gets, in this order: an article that is waiting, the
 * choice of the day, or the article of the best event that was chosen. Every refusal is written down with its reason.
 * All methods run inside the transaction of the caller.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_AI_Queue {
 public const INPUT='cyberdat-ai-news-input/1';
 /** What the editor on the PC may say about a candidate it does not take. */
 public const REFUSALS=['ADVERTISEMENT','CUSTOMER_STORY','TUTORIAL','MINOR_RELEASE','VULNERABILITY','NOT_NEWS','NOT_ABOUT_AI','ALREADY_TOLD','TOO_FEW_FACTS'];
 public function __construct(private CDCA_AI_Store $a,private CDCA_Store $s) {}

 // ---- what the PC gets
 /** @return array{task:?array,reason:string} */
 public function claim(string $worker): array {
  $this->recover();$t=$this->a->row("SELECT * FROM {$this->a->t('tasks')} WHERE state='open' AND kind='article' ORDER BY id LIMIT 1 FOR UPDATE");
  if($t!==null){if($this->current($t)){return $this->lease($t,$worker);}$this->a->update('tasks',['state'=>'cancelled','updated'=>$this->a->now()],['id'=>$t['id']]);return $this->claim($worker);}
  if(!CDCA_AI_Store::enabled()){return ['task'=>null,'reason'=>'DISABLED'];}
  if($this->a->row("SELECT id FROM {$this->a->t('tasks')} WHERE state='leased' LIMIT 1")!==null){return ['task'=>null,'reason'=>'BUSY'];}
  $places=$this->a->places();if($places<1){return ['task'=>null,'reason'=>'DAY_IS_FULL'];}if(!$this->a->rested()){return ['task'=>null,'reason'=>'TOO_SOON'];}
  $open=$this->a->row("SELECT * FROM {$this->a->t('tasks')} WHERE state='open' AND kind='select' ORDER BY id LIMIT 1 FOR UPDATE");
  if($this->a->row("SELECT id FROM {$this->a->t('items')} WHERE state='ready' LIMIT 1")!==null){
   $payload=$this->choice();if($open!==null){$this->a->update('tasks',['payload'=>cdca_json($payload)],['id'=>$open['id']]);$id=(int)$open['id'];}else{$id=$this->task('select',0,0,$payload);}
   return $this->lease($this->a->row("SELECT * FROM {$this->a->t('tasks')} WHERE id=%d",$id),$worker);
  }
  $job=$this->best();if($job===null){return ['task'=>null,'reason'=>'NO_NEWS'];}
  return $this->lease($this->a->row("SELECT * FROM {$this->a->t('tasks')} WHERE job_id=%d AND state='open'",$job),$worker);
 }
 private function task(string $kind,int $job,int $revision,array $payload): int {return $this->a->insert('tasks',['kind'=>$kind,'job_id'=>$job,'revision'=>$revision,'state'=>'open','payload'=>cdca_json($payload),'answer'=>'','created'=>$this->a->now(),'updated'=>$this->a->now()]);}
 private function lease(array $t,string $worker): array {
  $token=bin2hex(random_bytes(32));$until=$this->a->now()+(int)CDCA_AI_Sources::policy('lease_seconds');
  $this->a->update('tasks',['state'=>'leased','worker_id'=>$worker,'token_hash'=>hash('sha256',$token),'lease_until'=>$until,'tries'=>(int)$t['tries']+1,'updated'=>$this->a->now()],['id'=>$t['id']]);
  return ['task'=>['id'=>(int)$t['id'],'token'=>$token,'kind'=>$t['kind'],'try'=>(int)$t['tries']+1,'lease_seconds'=>(int)CDCA_AI_Sources::policy('lease_seconds'),'payload'=>json_decode($t['payload'],true)],'reason'=>''];
 }
 /** An article task belongs to one state of its job: refused, corrected or asked for again, and it is history. */
 private function current(array $t): bool {if($t['kind']!=='article'){return true;}$j=$this->s->read((int)$t['job_id'],true);return $j['status']==='queued'&&(int)$j['revision']===(int)$t['revision'];}
 private function recover(): void {foreach($this->a->rows("SELECT * FROM {$this->a->t('tasks')} WHERE state='leased' AND lease_until<%d FOR UPDATE",$this->a->now()) as $t){$this->back($t,'LEASE_EXPIRED');}}
 private function back(array $t,string $code): void {
  $last=(int)$t['tries']>=(int)CDCA_AI_Sources::policy('attempts');$this->a->update('tasks',['state'=>$last?'failed':'open','error'=>$code,'token_hash'=>'','lease_until'=>0,'updated'=>$this->a->now()],['id'=>$t['id']]);$this->a->log($last?'TASK_FAILED':'TASK_RETURNED',$t['kind'].' · '.$code,'',0,(int)$t['job_id']);
  if($t['kind']==='article'&&$this->current($t)){$this->s->write((int)$t['job_id'],['last_error'=>$last?'ai_failed':'','attempts'=>min(3,(int)$t['tries']),'updated'=>$this->a->now()]);$this->s->event((int)$t['job_id'],$last?'ai_failed':'ai_returned','queued','queued','system');}
 }
 /** The leased task of this worker, or an error the worker understands. */
 private function mine(int $id,string $token,string $worker): array {
  $t=$this->a->row("SELECT * FROM {$this->a->t('tasks')} WHERE id=%d FOR UPDATE",$id);CDCA_C2_Error::need($t!==null&&$t['worker_id']===$worker&&hash_equals((string)$t['token_hash'],hash('sha256',$token)),'STALE_LEASE');return $t;
 }
 private function open(array $t): void {CDCA_C2_Error::need($t['state']==='leased'&&(int)$t['lease_until']>=$this->a->now()&&$this->current($t),'STALE_LEASE');}

 // ---- the choice
 private function choice(): array {
  $p=CDCA_AI_Sources::policy(...);$rows=$this->a->rows("SELECT * FROM {$this->a->t('items')} WHERE state='ready' ORDER BY published DESC,id DESC LIMIT %d",(int)$p('candidates_most'));
  $view=static function(array $i)use($p): array {$s=CDCA_AI_Sources::get($i['source']);return ['id'=>(int)$i['id'],'publisher'=>CDCA_AI_Sources::publisher($s,$i['url']),'published'=>gmdate('Y-m-d',(int)$i['published']),'title'=>$i['title'],'lead'=>mb_substr(preg_replace('/\s+/u',' ',$i['lead']),0,(int)$p('lead_chars')),'chars'=>mb_strlen($i['body']),'only_a_hint'=>$s['role']!=='main'];};
  $taken=$this->a->rows("SELECT event,MAX(event_title) title,MAX(weight) weight FROM {$this->a->t('items')} WHERE state='taken' GROUP BY event ORDER BY weight DESC LIMIT 40");
  return ['today'=>gmdate('Y-m-d',$this->a->now()),'candidates'=>array_map($view,$rows),'waiting'=>array_map(static fn($r)=>['event'=>$r['event'],'title'=>$r['title'],'weight'=>(int)$r['weight']],$taken),'told'=>array_map(static fn($r)=>['event'=>$r['event'],'title'=>$r['title'],'day'=>gmdate('Y-m-d',(int)$r['at'])],$this->a->told())];
 }
 public static function event(string $name): string {return trim(substr(preg_replace('/[^a-z0-9]+/','-',strtolower($name)),0,100),'-');}
 public function chosen(array $t,array $choices): array {
  $asked=[];foreach(json_decode($t['payload'],true)['candidates'] as $c){$asked[$c['id']]=true;}$told=array_column($this->a->told(),null,'event');$took=0;$left=0;
  foreach($choices as $c){
   CDCA_C2_Error::need(is_array($c)&&is_int($c['id']??null)&&isset($asked[$c['id']])&&is_bool($c['take']??null)&&is_string($c['note']??null)&&mb_strlen($c['note'])<=300,'INVALID_SCHEMA');unset($asked[$c['id']]);
   $i=$this->a->item($c['id']);if($i['state']!=='ready'){continue;}
   if(!$c['take']){CDCA_C2_Error::need(in_array($c['reason']??'',self::REFUSALS,true),'INVALID_SCHEMA');$this->a->drop($i,$c['reason'],$c['note']);++$left;continue;}
   $event=self::event((string)($c['event']??''));CDCA_C2_Error::need($event!==''&&is_string($c['event_title']??null)&&trim($c['event_title'])!==''&&mb_strlen($c['event_title'])<=300&&isset(cdan_types()[$c['kind']??''])&&is_int($c['weight']??null)&&$c['weight']>=1&&$c['weight']<=10,'INVALID_SCHEMA');
   if(isset($told[$event])){$this->a->drop($i,'ALREADY_TOLD',$told[$event]['title']);++$left;continue;}
   $this->a->update('items',['state'=>'taken','event'=>$event,'event_title'=>$c['event_title'],'kind'=>$c['kind'],'weight'=>$c['weight'],'reason'=>'','judged'=>$this->a->now(),'updated'=>$this->a->now()],['id'=>$i['id']]);$this->a->log('TAKEN',$i['title'].' · важность '.$c['weight'].($c['note']!==''?' · '.$c['note']:''),$i['source'],(int)$i['id']);++$took;
  }
  // Every candidate gets an answer; one the editor forgot is asked about again with the next choice.
  $this->a->log('CHOICE','взято '.$took.', отклонено '.$left.($asked?', без ответа '.count($asked):''));return ['taken'=>$took,'dropped'=>$left,'unanswered'=>count($asked)];
 }

 // ---- the article
 /** The most important event that has a source with facts of its own becomes a job. */
 private function best(): ?int {
  $rows=$this->a->rows("SELECT * FROM {$this->a->t('items')} WHERE state='taken' ORDER BY weight DESC,published DESC,id LIMIT 300");$events=[];foreach($rows as $r){$events[$r['event']][]=$r;}
  // Of two events that matter alike the one of another publisher comes first: the page is not the blog of one company.
  $of=static fn($i)=>CDCA_AI_Sources::get($i['source'])['publisher'];$recent=array_map($of,$this->a->rows("SELECT DISTINCT source FROM {$this->a->t('items')} WHERE state='used' AND updated>%d",$this->a->now()-2*86400));
  $order=static function(array $e)use($of,$recent): array {$w=max(array_map(static fn($i)=>(int)$i['weight'],$e));return [$w-(array_intersect(array_map($of,$e),$recent)?1:0),$w];};uasort($events,static fn($x,$y)=>$order($y)<=>$order($x));
  foreach($events as $event=>$items){
   $weight=max(array_map(static fn($i)=>(int)$i['weight'],$items));if($weight<(int)CDCA_AI_Sources::policy('weight_least')){continue;}
   $main=array_filter($items,static fn($i)=>CDCA_AI_Sources::get($i['source'])['role']==='main'&&mb_strlen($i['body'])>=(int)CDCA_AI_Sources::policy('text_least'));if(!$main){continue;}
   return $this->job((string)$event,$items);
  }return null;
 }
 private function job(string $event,array $items): int {
  $p=CDCA_AI_Sources::policy(...);$rank=static fn($i)=>[['main'=>0,'note'=>1,'hint'=>2][CDCA_AI_Sources::get($i['source'])['role']],-mb_strlen($i['body'])];usort($items,static fn($a,$b)=>$rank($a)<=>$rank($b));$first=$items[0];$left=(int)$p('article_text_most');$sources=[];
  foreach(array_slice($items,0,(int)$p('sources_per_article')) as $i){$s=CDCA_AI_Sources::get($i['source']);$text=mb_substr($i['body'],0,min($left,$s['role']==='main'?(int)$p('text_most'):(int)$p('note_most')));if($text===''||$sources&&$left<800){continue;}$left-=mb_strlen($text);
   $sources[]=['id'=>'S'.(count($sources)+1),'publisher'=>CDCA_AI_Sources::publisher($s,$i['url']),'title'=>$i['title'],'url'=>preg_replace('/#\d{4}-\d\d-\d\d$/D','',$i['url']),'published_at'=>gmdate('Y-m-d',(int)$i['published']),'role'=>$s['partner']?'partner':($s['group']==='law'?'regulator':'first_party'),'supplementary'=>$s['role']!=='main','text'=>$text];}
  $kinds=array_count_values(array_column($items,'kind'));arsort($kinds);$subject=$first['event_title'];$now=$this->a->now();$snapshot=['schema'=>'cyberdat-ai-news-evidence/1','event'=>$event,'scope'=>['target'=>['vendor'=>'','product'=>$subject]],'sources'=>$sources];
  $brief=['schema'=>'cyberdat-ai-news-brief/1','language'=>'en','is_test'=>false,'kind'=>(string)array_key_first($kinds),'weight'=>(int)$first['weight'],'sufficiency'=>['generation_allowed'=>true,'status'=>'official sources, human review required','allowed_format'=>'ai_news','missing_fields'=>[]],'evidence'=>['subject'=>$subject,'sources'=>array_map(static fn($s)=>array_diff_key($s,['text'=>1]),$sources),'cves'=>[],'limitations'=>['The statements of a company about itself are its own.']]];
  $topic=hash('sha256','ai-news:'.$event);$source=CDCA_C2_JSON::hash(CDCA_C2_JSON::object($snapshot));
  cdca_need($this->s->db->insert($this->s->p.'jobs',['job_key'=>hash('sha256','ai-news:'.$event.':'.$source),'topic_id'=>$topic,'research_item'=>0,'source_hash'=>$source,'brief'=>cdca_json($brief),'template'=>CDCA_AI_Store::TEMPLATE,'status'=>'queued','is_test'=>0,'created'=>$now,'updated'=>$now])!==false,'content_create');$id=(int)$this->s->db->insert_id;$this->s->event($id,'ai_news_chosen','','queued','ai-news');
  foreach($items as $i){$this->a->update('items',['state'=>'used','job_id'=>$id,'updated'=>$now],['id'=>$i['id']]);$this->a->log('ARTICLE',$i['title'],$i['source'],(int)$i['id'],$id);}
  $this->freeze($id,1,$snapshot,$brief,'ai-news',null);return $id;
 }
 /** The frozen input of one revision and its task. */
 private function freeze(int $id,int $revision,array $snapshot,array $brief,string $actor,?string $words): void {
  $evidence=CDCA_C2_JSON::object($snapshot);$input=CDCA_C2_JSON::object(['schema'=>self::INPUT,'job_id'=>$id,'revision'=>$revision,'brief'=>['kind'=>$brief['kind'],'event'=>$snapshot['event'],'subject'=>$brief['evidence']['subject'],'owner_words'=>$words],'evidence_snapshot'=>$evidence,'evidence_sha256'=>CDCA_C2_JSON::hash($evidence)]);
  cdca_need($this->s->db->insert($this->s->p.'c2_snapshots',['job_id'=>$id,'revision'=>$revision,'input_json'=>CDCA_C2_JSON::canonical($input),'input_hash'=>CDCA_C2_JSON::hash($input),'source_hash'=>CDCA_C2_JSON::hash($evidence),'brief_hash'=>cdca_hash($brief),'legacy_brief'=>cdca_json($brief),'created'=>$this->a->now(),'actor'=>substr($actor,0,64)])!==false,'content_database');
  $last=$this->s->db->get_col($this->s->db->prepare("SELECT v.document FROM {$this->s->p}versions v JOIN {$this->s->p}jobs j ON j.id=v.job_id WHERE j.template=%s AND j.id<>%d AND j.status<>'rejected' ORDER BY v.id DESC LIMIT 12",CDCA_AI_Store::TEMPLATE,$id));cdca_need(!$this->s->db->last_error,'content_read');
  $this->task('article',$id,$revision,['job_id'=>$id,'input_sha256'=>CDCA_C2_JSON::hash($input),'input'=>json_decode(CDCA_C2_JSON::canonical($input),true),'last_headlines'=>array_slice(array_values(array_unique(array_filter(array_map(static fn($d)=>json_decode($d,true)['headline']??'',$last)))),0,6)]);
 }
 /** Written again from the same frozen source, for the button of the owner and for a refused article that is brought back. */
 public function again(int $id,int $revision,string $actor,?string $words): void {
  $row=$this->a->row("SELECT * FROM {$this->s->p}c2_snapshots WHERE job_id=%d ORDER BY revision DESC LIMIT 1",$id);cdca_need($row!==null,'rewrite_old');$in=json_decode($row['input_json'],true);
  foreach($this->a->rows("SELECT id FROM {$this->a->t('tasks')} WHERE job_id=%d AND state IN ('open','leased')",$id) as $t){$this->a->update('tasks',['state'=>'cancelled','updated'=>$this->a->now()],['id'=>$t['id']]);}
  $this->freeze($id,$revision,$in['evidence_snapshot'],json_decode($row['legacy_brief'],true),$actor,$words!==null&&trim($words)!==''?mb_substr(trim($words),0,1000):null);
 }
 public static function waits(CDCA_Store $s,int $id): bool {$a=new CDCA_AI_Store($s);return $a->row("SELECT id FROM {$a->t('tasks')} WHERE job_id=%d AND state IN ('open','leased') LIMIT 1",$id)!==null;}

 // ---- what the PC brings back
 public function complete(string $worker,string $key,int $id,string $token,stdClass $result): array {
  $t=$this->mine($id,$token,$worker);$sha=CDCA_C2_JSON::hash($result);
  if($t['state']==='done'){$old=json_decode($t['answer'],true);CDCA_C2_Error::need(hash_equals($old['sha256'],$sha),'IDEMPOTENCY_CONFLICT');return ['idempotent'=>true]+$old['ack'];}$this->open($t);
  if($t['kind']==='select'){$v=json_decode(CDCA_C2_JSON::canonical($result),true);CDCA_C2_Error::need(array_is_list($v['choices']??null)&&count($v['choices'])<=(int)CDCA_AI_Sources::policy('candidates_most'),'INVALID_SCHEMA');$ack=['kind'=>'select']+$this->chosen($t,$v['choices']);}
  else{$ack=$this->draft($t,$worker,$key,$result);}
  $this->a->update('tasks',['state'=>'done','error'=>'','answer'=>cdca_json(['sha256'=>$sha,'ack'=>$ack]),'updated'=>$this->a->now()],['id'=>$id]);return $ack;
 }
 private function draft(array $t,string $worker,string $key,stdClass $r): array {
  $id=(int)$t['job_id'];$j=$this->s->read($id,true);$p=json_decode($t['payload'],true);$row=$this->a->row("SELECT input_json,input_hash FROM {$this->s->p}c2_snapshots WHERE job_id=%d AND revision=%d",$id,(int)$t['revision']);
  CDCA_C2_Error::need($row!==null&&hash_equals($row['input_hash'],$p['input_sha256'])&&($r->input_sha256??'')===$row['input_hash'],'INPUT_CHANGED');$input=CDCA_C2_JSON::decode($row['input_json'],CDCA_C2_Limits::get('job_bytes'));
  CDCA_C2_Error::need(($r->document??null) instanceof stdClass&&strlen(CDCA_C2_JSON::canonical($r->document))<=60000,'INVALID_SCHEMA');CDCA_AI_Document::document($r->document,$input);
  $v=$r->provenance??null;CDCA_C2_Error::need($v instanceof stdClass&&is_string($v->model??null)&&preg_match('/^[\w.:\/-]{1,80}$/D',$v->model)===1&&is_int($v->duration_ms??null)&&$v->duration_ms>=0&&strlen(CDCA_C2_JSON::canonical($v))<=4000,'INVALID_PROVENANCE');
  $own=1+count($this->s->workerVersions($id));CDCA_C2_Error::need($own<=CDCA_C2_Limits::get('versions'),'CAPACITY_UNAVAILABLE');$last=$this->a->row("SELECT MAX(version) n FROM {$this->s->p}versions WHERE job_id=%d",$id);$version=1+(int)$last['n'];$sha=CDCA_C2_JSON::hash($r->document);
  $quality=CDCA_C2_JSON::object(['schema'=>'cyberdat-ai-news-quality/1','input_sha256'=>$row['input_hash'],'evidence_sha256'=>$input->evidence_sha256,'provenance'=>$v,'server_checks'=>['policy'=>'ai-news/1','schema_valid'=>true,'facts_valid'=>true,'no_active_content'=>true],'truth_verified'=>false,'human_review_required'=>true,'worker_id'=>$worker,'key_id'=>$key]);
  cdca_need($this->s->db->insert($this->s->p.'versions',['job_id'=>$id,'version'=>$version,'submission'=>hash('sha256','ai-news:'.$t['id'].':'.$sha),'document_hash'=>$sha,'document'=>CDCA_C2_JSON::canonical($r->document),'quality'=>CDCA_C2_JSON::canonical($quality),'is_mock'=>0,'created'=>$this->a->now()])!==false,'draft_write');
  $this->s->write($id,['status'=>'draft_ready','last_error'=>'','attempts'=>(int)$t['tries'],'revision'=>(int)$j['revision']+1,'updated'=>$this->a->now()]);$this->s->event($id,'ai_draft_saved','queued','draft_ready',$worker);
  return ['kind'=>'article','job_id'=>$id,'draft_version'=>$own,'document_sha256'=>$sha];
 }
 public function fail(string $worker,int $id,string $token,string $code): array {$t=$this->mine($id,$token,$worker);CDCA_C2_Error::need(preg_match('/^[A-Z][A-Z0-9_]{2,63}$/D',$code)===1,'INVALID_SCHEMA');if($t['state']==='leased'){$this->back($t,$code);}return ['kind'=>$t['kind']];}
}
