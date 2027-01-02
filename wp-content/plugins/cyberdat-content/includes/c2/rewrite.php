<?php
/**
 * "Write again" (owner 28.12): an article goes back to the worker and comes out as the next version. Old versions, their covers,
 * the decisions and the history stay; nothing is approved here.
 *
 * The source in Research is the same: the frozen input is frozen again under a new revision, at once. The source changed: the press is
 * kept as a request, and the next cycle of the automatic import collects the material with its own steps (the browser never reads
 * sources). Until that succeeds the article keeps its status; a refusal is said on the card.
 *
 * Requests and what became of them are in c2_receipts, the audit store of the queue: operations rewrite_ask and rewrite. No new table.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_C2_Rewrite {
 public const REASONED=['draft_ready','in_review'];
 /** What the worker claims: an article about a vulnerability of protocol 2.5, or an investigation. */
 public const BRIEF='cyberdat-content-worker-brief/2.5';
 private const TRIES=4;
 private const SECONDS=45; // a cycle has less than five minutes for everything; what does not fit waits for the next one

 // ---- may this article be written again
 private static function meta(CDCA_Store $s,int $id,bool $lock=false,bool $short=false): ?array {
  $j=$s->read($id);if(self::ai($j)){return ['blocked'=>CDCA_AI_Queue::waits($s,$id)?'':'ai_failed','lease_id'=>'','parent_revision'=>$j['revision'],'source_hash'=>$j['source_hash']];}
  $m=$s->db->get_row($s->db->prepare("SELECT m.blocked,m.lease_id,m.parent_revision,".($short?'n.source_hash':'n.*')." FROM {$s->p}c2_jobs m JOIN {$s->p}c2_snapshots n ON n.job_id=m.job_id AND n.revision=m.snapshot_revision WHERE m.job_id=%d".($lock?' FOR UPDATE':''),$id),ARRAY_A);cdca_need(!$s->db->last_error,'content_database');return $m?:null;
 }
 /** AI News keeps its frozen input and its task in a store of its own; the button and its rules are the same. */
 private static function ai(array $j): bool {return $j['template']==='ai_news'&&class_exists('CDCA_AI_Queue',false);}
 private static function has(CDCA_Store $s,string $table): bool {return $s->db->get_var($s->db->prepare('SHOW TABLES LIKE %s',$s->db->esc_like($s->p.$table)))===$s->p.$table;}
 private static function import(CDCA_Store $s,int $id): ?array {if(!self::has($s,'c2_imports')){return null;}$r=$s->db->get_row($s->db->prepare("SELECT * FROM {$s->p}c2_imports WHERE job_id=%d",$id),ARRAY_A);cdca_need(!$s->db->last_error,'content_database');return $r?:null;}
 /** A job of the queue that no worker will take by itself: it waits for a person, or an old "Queue for generation" left its input behind. */
 private static function stuck(array $job,array $m): bool {return $m['blocked']!==''||$job['last_error']==='c2_needs_human_review'||(int)$m['parent_revision']!==(int)$job['revision']||(int)$job['attempts']>=CDCA_C2_Limits::get('attempts');}
 /** Everything but the source. An empty answer: yes; else the code of the reason. */
 public static function refusal(CDCA_Store $s,array $job,?array $m): string {
  if((int)$job['is_test']){return 'rewrite_test';}
  if($job['status']==='processing'){return 'rewrite_busy';}
  if($job['status']==='approved'){return 'rewrite_approved';}
  if(!in_array($job['status'],['draft_ready','in_review','rejected','queued'],true)){return 'rewrite_status';}
  if($m===null){return 'rewrite_old';}
  if($m['lease_id']!==''&&$job['lease_hash']!==''&&(int)$job['lease_until']>$s->now()){return 'rewrite_busy';}
  if($job['status']==='queued'&&!self::stuck($job,$m)){return 'rewrite_queued';}
  if(self::has($s,'publications')){$state=$s->db->get_var($s->db->prepare("SELECT status FROM {$s->p}publications WHERE job_id=%d",$job['id']));cdca_need(!$s->db->last_error,'content_database');if($state&&$state!=='cancelled'){return 'rewrite_published';}}
  if(count($s->workerVersions((int)$job['id']))>=CDCA_C2_Limits::get('versions')){return 'rewrite_versions';}
  if($job['status']==='rejected'&&$s->db->get_var($s->db->prepare("SELECT id FROM {$s->p}jobs WHERE topic_id=%s AND template=%s AND id<>%d AND is_test=0 AND status NOT IN ('rejected','approved') LIMIT 1",$job['topic_id'],$job['template'],$job['id']))){return 'rewrite_topic';}
  return '';
 }
 /** The old input is still good: whole, of the format the worker takes, made from what Research holds today. Else null, and the material is collected anew. */
 private static function input(CDCA_Store $s,array $job,array $m): ?stdClass {
  try{
   $in=CDCA_C2_JSON::decode($m['input_json'],CDCA_C2_Limits::get('job_bytes'));$private=json_decode($m['legacy_brief'],true,64,JSON_THROW_ON_ERROR);$audit=$private['c2_scope_audit']??null;
   $same=hash_equals($m['input_hash'],CDCA_C2_JSON::hash($in))&&hash_equals($in->evidence_sha256,CDCA_C2_JSON::hash($in->evidence_snapshot))&&in_array($in->brief->schema??'',[self::BRIEF,CDCA_C2_Investigation::BRIEF],true)
    &&hash_equals($job['source_hash'],$m['source_hash'])&&hash_equals(cdca_hash(cdca_job_brief($job)),$m['brief_hash'])
    &&is_string($audit['original_input_json']??null)&&hash_equals(hash('sha256',$audit['original_input_json']),$audit['manifest']['original_sha256']??'')&&hash_equals(CDCA_C2_JSON::hash(CDCA_C2_JSON::object($audit['manifest'])),$in->evidence_snapshot->scope->audit_sha256);
   if(!$same||!cdca_research_current($job)){return null;}
   // The worker writes with the models of today. The browser may not read the settings with the secrets, so they come from the newest input of this format.
   $newest=$s->db->get_var($s->db->prepare("SELECT input_json FROM {$s->p}c2_snapshots WHERE JSON_UNQUOTE(JSON_EXTRACT(CASE WHEN JSON_VALID(input_json) THEN input_json ELSE '{}' END,'$.brief.schema')) IN (%s,%s) ORDER BY created DESC,job_id DESC LIMIT 1",self::BRIEF,CDCA_C2_Investigation::BRIEF));if($newest){$in->generation->allowed_models=json_decode($newest)->generation->allowed_models;}
   $schema=CDCA_C2_Schema::group();$schema->validate('job.schema.json#/properties/input',$in);
   if(CDCA_C2_Investigation::is($in)){CDCA_C2_Investigation::input($in,CDCA_C2_Investigation_Publishers::listed());}else{CDCA_C2_Group::validate($in);(new CDCA_C2_Snapshot($schema,new CDCA_C2_Facts($schema->caps())))->validate($in->evidence_snapshot);}
   return $in;
  }catch(CDCA_C2_Error|JsonException|TypeError $e){return null;}
 }
 /** Changed or unreadable material can only be collected for a job the automatic import made from Research. */
 private static function collectable(?array $import): string {return $import===null?'rewrite_manual':((int)$import['research_item']>0?'':'rewrite_investigation');}
 /** What a press would do; $short, for the card, compares the source only and leaves the check of the whole input to the press. @return array{do:string,code:string} do: queue, collect, no */
 public static function look(CDCA_Store $s,int $id,bool $short=false): array {
  $j=$s->read($id);$m=self::meta($s,$id,false,$short);$code=self::refusal($s,$j,$m);if($code!==''){return ['do'=>'no','code'=>$code];}
  if($short||self::ai($j)?hash_equals($j['source_hash'],$m['source_hash'])&&cdca_research_current($j):self::input($s,$j,$m)!==null){return ['do'=>'queue','code'=>''];}
  $code=self::collectable(self::import($s,$id));return $code===''?['do'=>'collect','code'=>'']:['do'=>'no','code'=>$code];
 }

 // ---- the press
 /** @param array{0:string,1:string}|null $why reason and words of the owner; needed for a draft */
 public static function press(CDCA_Store $s,int $id,int $revision,string $actor,?array $why=null): string {
  cdca_need(cdca_stage()&&current_user_can('manage_options'),'content_forbidden');
  $f=static fn()=>$s->tx(static function()use($s,$id,$revision,$actor,$why): string {
   $j=$s->read($id,true);cdca_need((int)$j['revision']===$revision,'stale_review');$m=self::meta($s,$id,true);
   $code=self::refusal($s,$j,$m);cdca_need($code==='',$code);if(in_array($j['status'],self::REASONED,true)){cdca_need($why!==null&&isset(CDCA_Owner_Edit::REASONS[$why[0]]),'reason_required');cdca_need(mb_strlen($why[1])<=1000,'reason_long');}
   if(self::ai($j)){self::queue($s,$j,$actor,$why);(new CDCA_AI_Queue(new CDCA_AI_Store($s),$s))->again($id,$revision+1,$actor,$why[1]??null);return 'queue';}
   $in=self::input($s,$j,$m);
   if($in===null){$code=self::collectable(self::import($s,$id));cdca_need($code==='',$code);self::ask($s,$j,$actor,$why);return 'collect';}
   $in->revision=$revision+1;$private=json_decode($m['legacy_brief'],true,64,JSON_THROW_ON_ERROR);
   self::insert($s,'c2_snapshots',['job_id'=>$id,'revision'=>$revision+1,'input_json'=>CDCA_C2_JSON::canonical($in),'input_hash'=>CDCA_C2_JSON::hash($in),'source_hash'=>$m['source_hash'],'brief_hash'=>$m['brief_hash'],'legacy_brief'=>cdca_json($private),'created'=>$s->now(),'actor'=>$actor]);
   self::queue($s,$j,$actor,$why);
   cdca_need($s->db->update($s->p.'c2_jobs',['snapshot_revision'=>$revision+1,'parent_revision'=>$revision+1,'blocked'=>'','lease_id'=>'','claim_id'=>'','input_profile'=>'','started'=>0,'deadline'=>0],['job_id'=>$id])!==false,'content_database');
   $s->event($id,'c2_snapshot_frozen','queued','queued',$actor);self::closeAsk($s,$j,'done','');return 'queue';
  });
  return class_exists('CDCA_Publications',false)&&CDCA_Publications::enabled()?(new CDCA_Publications($s))->lock($f):$f();
 }
 private static function insert(CDCA_Store $s,string $table,array $data): void {cdca_need($s->db->insert($s->p.$table,$data)!==false,'content_database');}
 /** Inside the transaction that freezes the input: the job is queued from the beginning, and the record says from where. */
 private static function queue(CDCA_Store $s,array $j,string $actor,?array $why): void {
  $id=(int)$j['id'];$next=(int)$j['revision']+1;$s->write($id,['status'=>'queued','revision'=>$next,'attempts'=>0,'next_attempt'=>$s->now(),'last_error'=>'','lease_until'=>0,'lease_hash'=>'','worker_id'=>'','updated'=>$s->now()]);$s->event($id,'c2_rewrite',$j['status'],'queued',$actor);
  if(in_array($j['status'],self::REASONED,true)&&$why!==null){CDCA_Owner_Edit::reason($s,$j,'queued',$why[0],$why[1]);}
  self::keep($s,$id,'rewrite','rewrite:'.$id.':'.$j['revision'],['actor'=>$actor,'from'=>$j['status'],'revision'=>(int)$j['revision'],'attempts'=>(int)$j['attempts'],'last_error'=>$j['last_error']]);
 }
 private static function keep(CDCA_Store $s,int $id,string $operation,string $key,array $data): void {$json=cdca_json($data);self::insert($s,'c2_receipts',['receipt_key'=>hash('sha256',$key),'worker_id'=>substr('admin:'.get_current_user_id(),0,32),'operation'=>$operation,'job_id'=>$id,'body_hash'=>hash('sha256',$json),'ack'=>$json,'created'=>$s->now(),'expires_at'=>null]);}

 // ---- the request for new material
 private static function key(array $j): string {return hash('sha256','rewrite-ask:'.$j['id'].':'.$j['revision']);}
 private static function ask(CDCA_Store $s,array $j,string $actor,?array $why,?string $mark=null): void {
  $data=['state'=>'waiting','code'=>'','tries'=>0,'revision'=>(int)$j['revision'],'actor'=>$actor,'why'=>$why]+($mark===null?[]:['mark'=>$mark]);$old=self::asked($s,$j);cdca_need($old===null||$old['state']!=='waiting','rewrite_waiting');
  if($old===null){self::keep($s,(int)$j['id'],'rewrite_ask','rewrite-ask:'.$j['id'].':'.$j['revision'],$data);}else{self::mark($s,$j,$data);}
  $s->event((int)$j['id'],'c2_rewrite_asked',$j['status'],$j['status'],$actor);
 }
 /**
  * The server asks by itself: the source of a job that waits in the queue changed. $mark is the difference; a collection that failed is
  * not begun again for the same one. False: nothing to ask, the card says why.
  */
 public static function renew(CDCA_Store $s,array $job,string $mark): bool {
  return $s->tx(static function()use($s,$job,$mark): bool {
   $j=$s->read((int)$job['id'],true);cdca_need((int)$j['revision']===(int)$job['revision']&&$j['status']==='queued','stale_review');$old=self::asked($s,$j);
   if(self::refusal($s,$j,self::meta($s,(int)$j['id'],true))!==''||self::collectable(self::import($s,(int)$j['id']))!==''||$old!==null&&($old['state']==='waiting'||($old['mark']??null)===$mark)){return false;}
   self::ask($s,$j,CDCA_C2_Source_Queue::ACTOR,null,$mark);return true;
  });
 }
 /** Another try cannot help. Everything else may be a site that did not answer. */
 private const FINAL=['REWRITE_RESEARCH_REFUSED','REWRITE_TOPIC_CHANGED','REWRITE_FORMAT_OLD','DUPLICATE_14_DAYS','DUPLICATE_EXISTING_JOB','JOB_TOO_LARGE','GROUP_TOO_LARGE'];
 /** The request of this state of the article; one of an earlier revision is history. */
 public static function asked(CDCA_Store $s,array $j): ?array {$r=$s->db->get_row($s->db->prepare("SELECT ack,created FROM {$s->p}c2_receipts WHERE receipt_key=%s",self::key($j)),ARRAY_A);cdca_need(!$s->db->last_error,'content_database');return $r?json_decode($r['ack'],true)+['at'=>(int)$r['created']]:null;}
 private static function mark(CDCA_Store $s,array $j,array $data): void {unset($data['at']);cdca_need($s->db->update($s->p.'c2_receipts',['ack'=>cdca_json($data),'created'=>$s->now()],['receipt_key'=>self::key($j)])!==false,'content_database');}
 private static function closeAsk(CDCA_Store $s,array $j,string $state,string $code): void {$old=self::asked($s,$j);if($old!==null&&$old['state']==='waiting'){self::mark($s,$j,['state'=>$state,'code'=>$code]+$old);}}

 // ---- the cycle of the automatic import answers the requests, before it looks for new topics; its daily limit counts new topics only
 /** @return list<array{job_id:int,done:bool,code:string}> */
 public static function collect(CDCA_C2_Auto_Import $auto,?callable $collect=null): array {
  $s=$auto->s;$out=[];$start=microtime(true);$rows=$s->db->get_results("SELECT job_id,ack FROM {$s->p}c2_receipts WHERE operation='rewrite_ask' AND ack LIKE '%\"state\":\"waiting\"%' ORDER BY created,job_id LIMIT 20",ARRAY_A);cdca_need(!$s->db->last_error,'content_database');
  foreach($rows as $row){
   $id=(int)$row['job_id'];$request=json_decode($row['ack'],true);$j=$s->read($id);$then=['id'=>$id,'revision'=>$request['revision']];
   if((int)$j['revision']!==$request['revision']){self::mark($s,$then,['state'=>'dropped','code'=>'stale_review']+$request);continue;}
   if($out&&microtime(true)-$start>self::SECONDS){break;}CDCA_C2_Auto_Trace::context((int)$j['research_item'],$id,'rewrite');$code='';$again=false;
   try{
    $code=self::refusal($s,$j,self::meta($s,$id));
    if($code===''&&self::input($s,$j,self::meta($s,$id))!==null){self::press($s,$id,(int)$j['revision'],$request['actor'],$request['why']);}
    elseif($code===''){
     $auto->recollect($j,static function(CDCA_C2_Store $s,callable $freeze)use($j,$id,$request): void {
      $now=$s->read($id,true);cdca_need((int)$now['revision']===(int)$j['revision'],'stale_review');$code=self::refusal($s,$now,self::meta($s,$id,true));cdca_need($code==='',$code);
      self::queue($s,$now,$request['actor'],$request['why']);$freeze();self::closeAsk($s,$now,'done','');
     },$collect);
    }
   }catch(Throwable $e){
    $again=$e instanceof CDCA_C2_PID_Infrastructure||$e instanceof CDCA_C2_Source_Infrastructure||in_array($e->getMessage(),['DATABASE_UNAVAILABLE','content_database','publication_busy'],true);
    $code=$again?'REWRITE_SYSTEM':($e instanceof CDCA_C2_Auto_Card?'ARTICLE_EVIDENCE_INSUFFICIENT':(preg_match('/^[A-Za-z][A-Za-z0-9_]{0,63}$/D',$e->getMessage())?$e->getMessage():'REWRITE_SYSTEM'));
   }
   if($code!==''){$tries=$request['tries']+1;if(isset($request['mark'])){$again=$again||preg_match('/^[A-Z]/',$code)===1&&!in_array($code,self::FINAL,true);if($code==='CAPACITY_UNAVAILABLE'&&$request['code']!==''){$code=$request['code'];}}self::mark($s,$then,['state'=>$again&&$tries<self::TRIES?'waiting':'failed','code'=>$code,'tries'=>$tries]+$request);$s->event($id,'c2_rewrite_refused',$j['status'],$j['status'],'c2-auto-import');}
   $out[]=['job_id'=>$id,'done'=>$code==='','code'=>$code];
  }
  return $out;
 }

 // ---- words for the owner
 public static function message(string $code): string {
  return match($code){
   'stale_review'=>'Статья уже изменилась. Обновите страницу и посмотрите, что с ней сейчас.','rewrite_waiting'=>'Запрос уже принят: сервер собирает свежий материал.',
   'rewrite_busy'=>'Статью прямо сейчас пишет воркер. Дождитесь новой версии.','rewrite_queued'=>'Статья уже стоит в очереди, воркер возьмёт её сам.',
   'rewrite_approved'=>'Статья одобрена. Сначала верните её на проверку (In Review).','rewrite_published'=>'Статья запланирована или опубликована, переписать её нельзя.',
   'rewrite_status'=>'В этом статусе переписать статью нельзя.','rewrite_test'=>'Это тестовое задание.','rewrite_versions'=>'У статьи уже 10 версий воркера, больше контракт не позволяет.',
   'rewrite_topic'=>'По этой теме в очереди уже есть другая статья.','rewrite_old'=>'У задания нет собранного материала для воркера, переписывать не из чего.',
   'rewrite_manual'=>'Источник изменился или задание старого формата. Оно добавлено вручную, а не автоимпортом, поэтому собрать его заново сервер не может.',
   'rewrite_investigation'=>'Издатель этого расследования больше не в списке, или формат статьи устарел. Собрать материал заново нельзя.',
   'REWRITE_RESEARCH_REFUSED'=>'В Research этот материал отклонён, в архиве или уже неактивен.','REWRITE_TOPIC_CHANGED'=>'Источник теперь говорит о другой уязвимости или другом продукте. Это уже другая тема.',
   'REWRITE_FORMAT_OLD'=>'Из нового материала вышло задание старого формата, воркер такие не берёт. Обычно это значит, что бюллетень вендора не найден.',
   'ARTICLE_EVIDENCE_INSUFFICIENT'=>'В новом материале не хватает подтверждений для статьи: нужны два независимых источника и бюллетень.','DUPLICATE_14_DAYS','DUPLICATE_EXISTING_JOB'=>'По этой уязвимости уже есть другая статья.',
   'CAPACITY_UNAVAILABLE'=>'Сервер не смог начать сбор: исчерпан лимит запросов к источникам по этому материалу или не готовы настройки автоимпорта.','JOB_TOO_LARGE','GROUP_TOO_LARGE'=>'Материала слишком много для одной статьи.',
   'IDENTITY_UNCERTAIN','PRODUCT_IDENTITY_CONFLICT','MULTIPLE_PRODUCTS'=>'Не удалось однозначно определить продукт по новым данным.',
   'SOURCE_REJECTED','SOURCE_APPLICABILITY_INVALID','SOURCE_PATH_DENIED','SOURCE_FORBIDDEN'=>'Источник не прошёл проверку: он не относится к этой уязвимости или не разрешён.',
   'REWRITE_SYSTEM'=>'Технический сбой при сборе материала. Попробуйте позже.','content_nonce'=>'Срок действия страницы истёк. Обновите её.','content_forbidden'=>'Переписать статью может только владелец.',
   'decision_confirmation_required'=>'Действие не подтверждено.','reason_required'=>'Выберите причину.','reason_long'=>'Пояснение длиннее 1000 знаков.','publication_busy'=>'Очередь занята, попробуйте ещё раз.',
   default=>'Новый материал не прошёл проверку сервера ('.$code.').'};
 }
}

function cdca_rewrite_nonce(int $job,int $revision): string {return 'cdca_rewrite_'.$job.'_'.$revision;}
function cdca_rewrite_submit(array $v,?CDCA_Store $store=null): array {
 cdca_need(cdca_stage()&&current_user_can('manage_options'),'content_forbidden');cdca_need(($_SERVER['REQUEST_METHOD']??'')==='POST','content_method');
 foreach(['id','revision'] as $k){cdca_need(is_string($v[$k]??null)&&preg_match('/^[1-9]\d{0,9}$/D',$v[$k])===1,'content_nonce');}$id=(int)$v['id'];$revision=(int)$v['revision'];
 cdca_need(is_string($v['_wpnonce']??null)&&wp_verify_nonce($v['_wpnonce'],cdca_rewrite_nonce($id,$revision)),'content_nonce');cdca_need(($v['confirm_rewrite']??'')==='1','decision_confirmation_required');
 return [$id,CDCA_C2_Rewrite::press($store??new CDCA_Store(),$id,$revision,'user:'.get_current_user_id(),is_string($v['reason']??null)?[$v['reason'],is_string($v['reason_words']??null)?$v['reason_words']:'']:null)];
}
function cdca_rewrite_hooks(): void {
 add_action('admin_post_cdca_c2_rewrite',static function(){
  try{[$id]=cdca_rewrite_submit(wp_unslash($_POST));wp_safe_redirect(cdca_admin_job_url($id));exit;}
  catch(Throwable $e){$code=$e instanceof CDCA_Error||$e instanceof CDCA_C2_Error?$e->getMessage():'REWRITE_SYSTEM';wp_die('<p>'.esc_html(CDCA_C2_Rewrite::message($code)).'</p><p>'.esc_html('Статус статьи не изменился.').'</p>','Content Queue',['response'=>409,'back_link'=>true]);}
 });
}
/** The button on the card, or why there is none; and what became of the last press. */
function cdca_rewrite_form(CDCA_Store $s,array $job): void {
 if(!class_exists('CDCA_C2_Rewrite',false)||!current_user_can('manage_options')||(int)$job['is_test']||!in_array($job['status'],['draft_ready','in_review','rejected','queued','processing'],true)){return;}
 $look=CDCA_C2_Rewrite::look($s,(int)$job['id'],true);if($look['code']==='rewrite_old'&&$job['status']==='queued'){return;}
 if(in_array($look['code'],['rewrite_queued','rewrite_busy'],true)){if($s->workerVersions((int)$job['id'])){echo '<div class="cdca-rewrite"><p class="cdca-rewrite-note" role="status">'.($look['code']==='rewrite_busy'?'Воркер пишет следующую версию.':'Следующая версия заказана: воркер возьмёт статью из очереди сам.').' Старые версии на месте.</p></div>';}return;}$asked=CDCA_C2_Rewrite::asked($s,$job);
 echo '<div class="cdca-rewrite">';
 if($asked&&$asked['state']==='waiting'){echo '<p class="cdca-rewrite-note" role="status">Источник этой статьи изменился. Сервер собирает свежий материал, обычно это занимает до 15 минут. Потом статья сама встанет в очередь. До этого её статус не меняется.</p></div>';return;}
 if($asked&&$asked['state']==='failed'){echo '<p class="cdca-rewrite-note" role="alert">'.esc_html('Собрать материал заново не получилось. '.CDCA_C2_Rewrite::message($asked['code']).' Статус статьи не изменился.').'</p>';}
 if($look['do']==='no'){echo '<p class="cdca-rewrite-note">'.esc_html('Написать заново нельзя. '.CDCA_C2_Rewrite::message($look['code'])).'</p></div>';return;}
 // The cycle of the automatic import asks by itself; the button is here when it has not done so for an hour.
 if($asked===null&&$look['do']==='collect'&&$job['status']==='queued'&&(int)$job['updated']>$s->now()-3600&&$s->db->get_var($s->db->prepare("SELECT blocked FROM {$s->p}c2_jobs WHERE job_id=%d",$job['id']))==='INPUT_CHANGED'){echo '<p class="cdca-rewrite-note" role="status">Сервер сам соберёт свежий материал, обычно это занимает до 15 минут. Потом задание снова встанет в очередь. Нажимать ничего не нужно.</p></div>';return;}
 $draft=in_array($job['status'],CDCA_C2_Rewrite::REASONED,true);
 echo '<form data-cdca-rewrite-form method="post" action="'.esc_url(admin_url('admin-post.php')).'"><input type="hidden" name="action" value="cdca_c2_rewrite"><input type="hidden" name="confirm_rewrite" value=""><input type="hidden" name="id" value="'.esc_attr((string)$job['id']).'"><input type="hidden" name="revision" value="'.esc_attr((string)$job['revision']).'">';wp_nonce_field(cdca_rewrite_nonce((int)$job['id'],(int)$job['revision']),'_wpnonce',false);
 if($draft){cdca_owner_reason_fields();}
 echo '<button type="submit" class="button cdca-rewrite-button">Написать заново</button><p class="description">'.esc_html(($look['do']==='collect'?'Источник изменился: сначала сервер соберёт свежий материал, это до 15 минут. ':'').'Воркер напишет следующую версию. Старые версии, их обложки и решения останутся.').'</p></form></div>';
}
