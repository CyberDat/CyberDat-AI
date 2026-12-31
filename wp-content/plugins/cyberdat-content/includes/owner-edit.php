<?php
/**
 * The owner corrects a draft in the queue. One saving makes one new version; a saved version never changes. The same goes for
 * bringing an old version back. Nothing here approves or publishes, and nothing calls the worker.
 *
 * What was corrected (place, before, after), what was brought back and why a draft was refused stay in c2_receipts, the
 * permanent audit store of the queue: operations owner_edit, owner_back, owner_reason. No new table.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_Owner_Edit {
 public const REASONS=['facts'=>'Ошибка в фактах','unclear'=>'Непонятно','boring'=>'Скучная тема','headline'=>'Плохой заголовок','repeat'=>'Повтор','other'=>'Другое'];
 private const RECHECKED=['NUMBER','VERSION','DATE','NAME','COPIED','QUOTE'];

 // ---- the text
 /** @param array<string,string> $texts place => new text; an empty text takes a point or a paragraph out */
 public static function save(CDCA_Store $s,int $job,int $revision,int $version,string $hash,array $texts,bool $ai): int {
  return self::commit($s,$job,$revision,$version,$hash,static function(array $last,array $quality)use($s,$job,$texts,$ai): array {
   $doc=json_decode($last['document'],true);$page=cdca_page_class($doc);cdca_need($page!==null,'edit_document');
   $input=cdca_admin_version_input($s,$job,$quality);cdca_need($input!==null,'edit_evidence');$snapshot=json_decode(CDCA_C2_JSON::canonical($input->evidence_snapshot),true);
   [$new,$changes,$moved]=self::apply($doc,$texts);cdca_need((bool)$changes,'edit_nothing');
   $new['marks']=self::marks($doc,$new,$moved);$object=CDCA_C2_JSON::object($new);
   try{if($page==='CDCA_C2_Page'){CDCA_C2_Schema::group()->validate('page.schema.json#/$defs/document',$object);}$page::document($object,$input);}catch(CDCA_C2_Error $e){throw new CDCA_Error($e->getMessage()==='ACTIVE_CONTENT'?'edit_active':'edit_refused');}
   $found=array_map(static fn($f)=>array_intersect_key($f,['place'=>1,'kind'=>1,'what'=>1]),$page==='CDCA_C2_Page'?CDCA_C2_Page::check($new,CDCA_C2_Page::source($snapshot)):$page::check($new,$snapshot));
   // A text taken from an AI stays one, also after the owner has put a comma into it.
   $foreign=$quality['owner_version']['ai_places']??[];$tainted=(bool)array_filter($changes,static fn($c)=>in_array($c['place'],$foreign,true));
   $places=array_values(array_filter(array_map(static fn($p)=>array_key_exists($p,$moved)?$moved[$p]:$p,array_merge($foreign,$ai?array_column($changes,'place'):[]))));
   return ['document'=>$new,'mark'=>['kind'=>'edit','ai_places'=>array_values(array_unique($places)),'findings'=>array_slice($found,0,40)],'action'=>'owner_edit','note'=>['changes'=>$changes,'text_from_ai'=>$ai,'training_allowed'=>!$ai&&!$tainted]];
  });
 }
 /** The old version stays where it is; its text becomes the newest version. */
 public static function restore(CDCA_Store $s,int $job,int $revision,int $version,string $hash,int $from): int {
  return self::commit($s,$job,$revision,$version,$hash,static function(array $last,array $quality)use($s,$job,$version,$from): array {
   $old=self::row($s,$job,$from);cdca_need($old&&$from<$version&&!(int)$old['is_mock']&&cdca_images_v4($old),'restore_version');
   cdca_need(!hash_equals($old['document_hash'],$last['document_hash']),'restore_same');
   $doc=json_decode($old['document'],true);$was=json_decode($old['quality'],true);
   cdca_need(($was['server_checks']['facts_valid']??null)===true&&hash_equals($old['document_hash'],CDCA_C2_JSON::hash(CDCA_C2_JSON::object($doc)))&&cdca_admin_version_input($s,$job,$was)!==null,'edit_evidence');
   return ['document'=>$doc,'quality'=>$was,'drawn'=>[$from,$old['document_hash']],'mark'=>['kind'=>'restore','restored'=>$from,'ai_places'=>$was['owner_version']['ai_places']??[]],'action'=>'owner_back','note'=>['restored_version'=>$from]];
  });
 }
 /** [the new document, [place, was, now], [old place => new place or null]] */
 private static function apply(array $doc,array $texts): array {
  $page=cdca_page_class($doc);$have=array_column($page::fields($doc),1,0);$changes=[];$new=$doc;$moved=[];
  foreach($texts as $place=>$text){
   $place=(string)$place;cdca_need(isset($have[$place]),'edit_place');$text=self::clean($text);if($text===$have[$place]){continue;}
   $name=self::name($place);if($text===''&&cdca_place_kept($doc,$place)){throw new CDCA_Error('edit_empty|'.$name);}
   if(mb_strlen($text)>self::limit($place,$page)){throw new CDCA_Error('edit_long|'.$name.'|'.self::limit($place,$page));}if(CDCA_C2_Page::active($text)){throw new CDCA_Error('edit_active|'.$name);}
   $changes[]=['place'=>$place,'was'=>$have[$place],'now'=>$text];$p=explode('/',$place);
   if(count($p)===3){$new[$p[0]][(int)$p[1]][$p[2]]=$text;}elseif(count($p)===2){$new[$p[0]][(int)$p[1]]=$text;}else{$new[$place]=$text;}
  }
  foreach($page==='CDCA_C2_Page'?['in_short','what_happened','explanation','what_to_do']:$page::LISTS as $k){if(!isset($new[$k])){continue;}$n=0;$kept=[];foreach($new[$k] as $i=>$x){if($x===''||is_array($x)&&($x['value']??null)===''){$moved[$k.'/'.$i]=null;continue;}if($n!==$i){$moved[$k.'/'.$i]=$k.'/'.$n;}$kept[]=$x;$n++;}$new[$k]=$kept;}
  return [$new,$changes,$moved];
 }
 private static function clean(mixed $t): string {
  cdca_need(is_string($t)&&strlen($t)<=40000&&mb_check_encoding($t,'UTF-8'),'edit_refused');
  return trim(preg_replace('/\s+/u',' ',preg_replace('/[\x{200B}\x{2060}\x{FEFF}\x{00AD}]|(?!\s)[\x00-\x1F\x7F]/u','',$t)));
 }
 /** The marks of the worker that still say something about the text. The five checks are made anew whenever the draft is shown. */
 private static function marks(array $old,array $new,array $moved): array {
  $page=cdca_page_class($new);$texts=array_column($page::fields($new),1,0);$before=array_column($page::fields($old),1,0);$out=[];
  $words=static function(array $t,string $place): int {$n=0;foreach($t as $p=>$x){if($p===$place||in_array($place,['what_happened','explanation'],true)&&str_starts_with($p,$place.'/')){$n+=count(preg_split('/\s+/u',$x));}}return $n;};
  foreach($old['marks'] as $m){
   if(in_array($m['code'],self::RECHECKED,true)){continue;}
   if(array_key_exists($m['place'],$moved)){if($moved[$m['place']]===null){continue;}$m['place']=$moved[$m['place']];}
   if($m['code']==='LONG'&&preg_match('/made for (\d+)$/D',$m['why'],$x)){$n=$words($texts,$m['place']);if($n<=(int)$x[1]){continue;}$m['why']=preg_replace('/: \d+ words/',': '.$n.' words',$m['why']);}
   // A sentence that was in the text and is not there any more needs no mark. REMOVED never was in the text.
   elseif($m['text']!==''&&$m['code']!=='REMOVED'){$in=static fn(array $t)=>array_keys(array_filter($t,static fn($x)=>str_contains($x,$m['text'])));if($in($before)&&!$in($texts)){continue;}if($m['place']!==''&&$in($texts)&&!in_array($m['place'],$in($texts),true)){$m['place']=$in($texts)[0];}}
   $out[]=$m;
  }
  return $out;
 }

 // ---- one new version, with its pictures
 private static function commit(CDCA_Store $s,int $job,int $revision,int $version,string $hash,callable $make): int {
  cdca_need(cdca_stage()&&current_user_can('manage_options'),'content_forbidden');$covers=cdca_cover_active();$undo=[];
  try{return $s->tx(static function()use($s,$job,$revision,$version,$hash,$make,$covers,&$undo): int {
   $j=$s->read($job,true);cdca_need((int)$j['revision']===$revision,'stale_review');cdca_need(in_array($j['status'],['draft_ready','in_review'],true)&&!(int)$j['is_test'],'edit_status');
   $last=$s->db->get_row($s->db->prepare("SELECT * FROM {$s->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1 FOR UPDATE",$job),ARRAY_A);
   cdca_need($last&&!(int)$last['is_mock']&&(int)$last['version']===$version&&hash_equals($last['document_hash'],$hash),'stale_review');$quality=json_decode($last['quality'],true);
   cdca_need(($quality['server_checks']['facts_valid']??null)===true&&hash_equals($hash,CDCA_C2_JSON::hash(CDCA_C2_JSON::object(json_decode($last['document'],true)))),'edit_evidence');
   $made=$make($last,$quality);$images=cdca_images_service($s);
   // The pictures: those of the version the text comes from. Nothing is drawn again.
   $mine=$images->drawn($job,$version,$hash);$drawn=isset($made['drawn'])?$images->drawn($job,...$made['drawn']):$mine;if($drawn!==$mine&&!$images->variants($job,...$drawn)){$drawn=$mine;}
   $chosen=null;try{$chosen=$images->selected($job,$version,$hash)['selection'];}catch(CDCA_C2_Error $e){if(!in_array($e->getMessage(),['ILLUSTRATION_REQUIRED','ILLUSTRATION_NOT_READY'],true)){throw $e;}}
   $cover=null;if($covers&&$chosen){try{$cover=cdca_cover_service($s)->current($job,$version,$hash);}catch(RuntimeException $e){if(in_array($e->getMessage(),['COVER_BUSY','RATE_LIMITED'],true)){throw $e;}}}
   $undo[]=$images->undo($job);if($covers){$undo[]=cdca_cover_service($s)->undo($job);}
   $actor='user:'.get_current_user_id();$next=$version+1;$object=CDCA_C2_JSON::object($made['document']);$sha=CDCA_C2_JSON::hash($object);
   $q=$made['quality']??$quality;$q['owner_version']=$made['mark']+['base_version'=>$version,'actor'=>$actor,'at'=>$s->now(),'images'=>['version'=>$drawn[0],'document_sha256'=>$drawn[1]]];
   cdca_need($s->db->insert($s->p.'versions',['job_id'=>$job,'version'=>$next,'submission'=>hash('sha256','owner-version:'.$job.':'.$next),'document_hash'=>$sha,'document'=>CDCA_C2_JSON::canonical($object),'quality'=>CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($q)),'is_mock'=>0,'created'=>$s->now()])!==false,'draft_write');
   $picture=$chosen&&$drawn===$mine?self::picture($s,$images,$job,$next,$sha,$chosen,$cover,$last,['document'=>json_encode($made['document']),'quality'=>json_encode($q)],$covers):'choose';
   $s->write($job,['revision'=>$revision+1,'updated'=>$s->now()]);$s->event($job,$made['action'],$j['status'],$j['status'],$actor);
   self::keep($s,$job,$made['action'],'owner-version:'.$job.':'.$next,['schema'=>'cyberdat-content-owner-version/1','from_version'=>$version,'to_version'=>$next,'from_sha256'=>$hash,'to_sha256'=>$sha,'evidence_sha256'=>$q['evidence_sha256']??null,'cover'=>$picture,'revision'=>$revision]+$made['note']);
   return $next;
  });}catch(Throwable $e){foreach($undo as $back){try{$back();}catch(Throwable $lost){error_log('CyberDat C2 owner edit: the picture state of job '.$job.' was not put back');}}throw $e;}
 }
 /** kept: the same cover, with its approval. rebuilt: approve it again. line: its words need the owner. */
 private static function picture(CDCA_Store $s,CDCA_C2_Images $images,int $job,int $version,string $hash,array $chosen,?array $cover,array $last,array $new,bool $covers): string {
  $r=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-illustration-selection/1','job_id'=>$job,'draft_version'=>$version,'batch_id'=>$chosen['batch_id'],'variant_id'=>$chosen['variant_id'],'document_sha256'=>$hash]);CDCA_C2_Schema::article31()->validate('illustration-selection.schema.json',$r);$images->select($r);$done='background';
  if($covers){
   $service=cdca_cover_service($s);$kept=null;[$was,$line]=self::reads($s,$job,$last);[$now]=self::reads($s,$job,$new);if($cover&&$was===$now){$kept=$service->carry($cover,$version,$hash);}
   if($kept){$done='kept';}
   // Words the owner wrote on the cover stay, unless they are simply those of the draft.
   else{try{$service->build($job,$version,$hash,$cover&&$cover['line']!==$line?$cover['line']:null,$cover['template_choice']??null);$done='rebuilt';}
    catch(RuntimeException $e){if(!in_array($e->getMessage(),['COVER_LINE_INVALID','COVER_LINE_REQUIRES_EDIT','COVER_LAYOUT_REQUIRES_EDIT','COVER_PANEL_TEXT_TOO_LONG','COVER_GLASS_FACTS_REQUIRED'],true)){throw $e;}return 'line';}}
  }
  $links=cdca_preview_linked($s,$job);if(count($links)===1&&get_post_status((int)$links[0]['ID'])==='draft'){cdca_images_featured($s,$job,$version,$hash);}
  return $done;
 }
 /** [what the cover reads of this version, the line it would write by itself] */
 private static function reads(CDCA_Store $s,int $job,array $row): array {
  $doc=json_decode($row['document'],true);$snapshot=cdca_admin_version_snapshot($s,$job,json_decode($row['quality'],true));cdca_need($snapshot!==null,'edit_evidence');
  $view=($doc['schema']??'')==='cyberdat-ai-news-document/1'?['schema'=>$doc['schema'],'cover_line'=>$doc['cover_line'],'key_facts'=>CDCA_AI_Document::cover($doc)]:(CDCA_C2_Page::is($doc)?cdca_page_cover_reads($doc,$snapshot):cdca_story_cover_document($doc,$snapshot));return [json_encode($view),CDCA_Cover_Policy::documentLine($view,(string)($view['key_facts']['product']??''),$snapshot)];
 }

 // ---- why a draft was refused
 public static function asks(string $to,bool $draft): bool {return $to==='rejected'||$to==='queued'&&$draft;}
 public static function reason(CDCA_Store $s,array $job,string $to,string $reason,string $words): void {
  $words=self::clean($words);cdca_need(isset(self::REASONS[$reason]),'reason_required');cdca_need(mb_strlen($words)<=1000,'reason_long');
  $v=$s->db->get_row($s->db->prepare("SELECT version,document_hash FROM {$s->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1",$job['id']),ARRAY_A);cdca_need(!$s->db->last_error,'content_read');
  self::keep($s,(int)$job['id'],'owner_reason','owner-reason:'.$job['id'].':'.$job['revision'],['schema'=>'cyberdat-content-owner-reason/1','decision'=>$to,'version'=>$v?(int)$v['version']:null,'document_sha256'=>$v['document_hash']??null,'reason'=>$reason,'words'=>$words,'revision'=>(int)$job['revision']]);
 }

 // ---- the audit store
 private static function keep(CDCA_Store $s,int $job,string $operation,string $key,array $data): void {
  $data+=['job_id'=>$job,'actor'=>'user:'.get_current_user_id(),'at'=>gmdate('Y-m-d\TH:i:s\Z',$s->now())];$json=CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($data));
  cdca_need($s->db->insert($s->p.'c2_receipts',['receipt_key'=>hash('sha256',$key),'worker_id'=>'admin:'.get_current_user_id(),'operation'=>$operation,'job_id'=>$job,'body_hash'=>hash('sha256',$json),'ack'=>$json,'created'=>$s->now(),'expires_at'=>null])!==false,'content_database');
 }
 /** Newest first. @param list<string> $operations */
 public static function kept(CDCA_Store $s,int $job,array $operations): array {
  $in=implode(',',array_fill(0,count($operations),'%s'));$rows=$s->db->get_results($s->db->prepare("SELECT ack,created FROM {$s->p}c2_receipts WHERE job_id=%d AND operation IN ($in) ORDER BY created DESC LIMIT 200",$job,...$operations),ARRAY_A);
  cdca_need(!$s->db->last_error,'content_database');
  $rows=array_map(static fn($r)=>json_decode($r['ack'],true)+['created'=>(int)$r['created']],$rows?:[]);usort($rows,static fn($a,$b)=>$b['revision']<=>$a['revision']);return $rows;
 }
 private static function row(CDCA_Store $s,int $job,int $version): ?array {$v=$s->db->get_row($s->db->prepare("SELECT * FROM {$s->p}versions WHERE job_id=%d AND version=%d",$job,$version),ARRAY_A);cdca_need(!$s->db->last_error,'content_read');return $v?:null;}

 // ---- words for the owner
 public static function name(string $place): string {
  $p=explode('/',$place);$n=(int)($p[1]??0)+1;
  return match($p[0]){'headline'=>'Заголовок','subheadline'=>'Подзаголовок','in_short'=>'In 30 seconds, пункт '.$n,'what_it_is'=>'What it is','what_happened'=>'What happened, абзац '.$n,'explanation'=>'How the attack works, абзац '.$n,'steps'=>'Шаг '.$n.(($p[2]??'')==='title'?', название':', текст'),'attack'=>'How the attack works','attacker_gets'=>'What the attacker gets','impact'=>'Impact','what_this_means'=>'What this means','what_to_do'=>'What to do, пункт '.$n,'unknowns'=>'What we don’t know',default=>class_exists('CDCA_AI_Document',false)?CDCA_AI_Document::name($place):$place};
 }
 public static function limit(string $place,string $page='CDCA_C2_Page'): int {
  if($page!=='CDCA_C2_Page'){return $page::limit($place);}
  static $p=null;$p??=json_decode(file_get_contents(dirname(__DIR__).'/resources/c2/group/page.schema.json'),true,64,JSON_THROW_ON_ERROR)['$defs']['document']['properties'];
  $k=explode('/',$place);$x=$p[$k[0]];return (int)(count($k)===3?$x['items']['properties'][$k[2]]['maxLength']:(count($k)===2?$x['items']['maxLength']:$x['maxLength']));
 }
 public static function message(Throwable $e): string {
  $p=explode('|',$e->getMessage());$where=isset($p[1])?'«'.$p[1].'»: ':'';
  return match($p[0]){
   'stale_review'=>'Статья уже изменилась: пришла новая версия или решение. Скопируйте свой текст, обновите страницу и внесите правку ещё раз.',
   'edit_status'=>'Править можно только статью в статусе Draft Ready или In Review. Одобренную сначала верните на проверку (In Review).',
   'edit_nothing'=>'Текст не изменился, сохранять нечего.','edit_place'=>'Такого места в статье нет. Обновите страницу.','edit_document'=>'Эта статья сделана в старом формате, править её здесь нельзя.',
   'edit_empty'=>$where.'это место нельзя оставить пустым.','edit_long'=>$where.'слишком длинно, помещается '.($p[2]??'').' знаков.','edit_active'=>$where.'ссылки, HTML и код в текст вставлять нельзя.',
   'edit_evidence'=>'Источник этой версии не прошёл проверку целостности, поэтому править её нельзя.','edit_refused'=>'Текст не принят: в нём есть знаки, которые статья не может хранить.',
   'restore_version'=>'Эту версию вернуть нельзя.','restore_same'=>'Текущая версия уже с таким же текстом.','reason_required'=>'Выберите причину.','reason_long'=>'Пояснение длиннее 1000 знаков.',
   'content_nonce'=>'Срок действия страницы истёк. Скопируйте свой текст и обновите страницу.','content_forbidden'=>'Править статью может только владелец.',
   'RATE_LIMITED','COVER_BUSY'=>'Картинки этой статьи сейчас заняты. Подождите несколько секунд и сохраните ещё раз.',
   default=>'Не сохранено. Статья не изменилась. Попробуйте ещё раз; если не поможет, сообщите номер задания.'};
 }
}

// ---- the queue
/** The class with the places and checks of this document; null: a format the owner cannot correct here. */
function cdca_page_class(mixed $doc): ?string {return class_exists('CDCA_C2_Page',false)&&CDCA_C2_Page::is($doc)?'CDCA_C2_Page':(class_exists('CDCA_AI_Document',false)&&CDCA_AI_Document::is($doc)?'CDCA_AI_Document':null);}
/** Places that may be changed but not left empty. */
function cdca_place_kept(array $doc,string $place): bool {return cdca_page_class($doc)==='CDCA_AI_Document'?CDCA_AI_Document::keep($place):$place==='headline'||str_starts_with($place,'steps/');}
function cdca_owner_can_edit(array $job,array $version): bool {return current_user_can('manage_options')&&in_array($job['status'],['draft_ready','in_review'],true)&&!(int)$job['is_test']&&!(int)$version['is_mock']&&cdca_page_class(json_decode($version['document'],true))!==null;}
function cdca_owner_nonce(int $job,int $version): string {return 'cdca_owner_'.$job.'_'.$version;}
function cdca_owner_fields(string $action,array $job,array $current): void {
 foreach(['action'=>$action,'id'=>$job['id'],'revision'=>$job['revision'],'version'=>$current['version'],'hash'=>$current['document_hash']] as $k=>$v){echo '<input type="hidden" name="'.esc_attr($k).'" value="'.esc_attr((string)$v).'">';}wp_nonce_field(cdca_owner_nonce((int)$job['id'],(int)$current['version']),'_wpnonce',false);
}
/** The bar that saves all corrected places at once; the texts themselves are pressed in the article. */
function cdca_owner_edit_form(array $job,array $version): void {
 $places=[];$doc=json_decode($version['document'],true);$page=cdca_page_class($doc);foreach($page::fields($doc) as [$place,$text]){$places[$place]=['text'=>$text,'name'=>CDCA_Owner_Edit::name($place),'limit'=>CDCA_Owner_Edit::limit($place,$page),'keep'=>cdca_place_kept($doc,$place)];}
 echo '<form class="cdca-owner-bar" data-cdca-owner-edit method="post" action="'.esc_url(admin_url('admin-post.php')).'" hidden>';cdca_owner_fields('cdca_owner_edit',$job,$version);
 echo '<p class="cdca-owner-count" role="status"></p><label class="cdca-owner-ai"><input type="checkbox" name="from_ai" value="1"> Текст взят у ИИ</label><p class="cdca-owner-error" role="alert" hidden></p><div class="cdca-owner-buttons"><button type="submit" class="button button-primary">Сохранить новую версию</button><button type="button" class="button" data-cdca-owner-reset>Отменить всё</button></div><script type="application/json">'.wp_json_encode($places,JSON_HEX_TAG|JSON_HEX_AMP|JSON_UNESCAPED_UNICODE).'</script></form>';
}
function cdca_owner_restore_form(array $job,array $current,int $from): void {
 echo '<form class="cdca-owner-restore" data-cdca-owner-restore method="post" action="'.esc_url(admin_url('admin-post.php')).'">';cdca_owner_fields('cdca_owner_restore',$job,$current);echo '<input type="hidden" name="from" value="'.esc_attr((string)$from).'"><button class="button">Вернуть эту версию</button><span>Её текст станет новой версией. Текущая останется в архиве.</span></form>';
}
/** Whose version this is, for the line above it. */
function cdca_owner_version_label(array $quality): string {
 $o=$quality['owner_version']??null;return $o===null?'':($o['kind']==='restore'?' · Возвращена версия '.(int)$o['restored']:' · Правка владельца, версия '.(int)$o['base_version']);
}
function cdca_owner_version_note($store,int $job,array $version,array $quality,bool $latest): void {
 if(empty($quality['owner_version'])){return;}$n=(int)$version['version'];$all=array_values(array_filter(CDCA_Owner_Edit::kept($store,$job,['owner_edit','owner_back']),static fn($r)=>(int)$r['to_version']===$n));if(!$all){return;}$r=$all[0];
 if($latest){echo '<p class="cdca-owner-note">'.esc_html(['kept'=>'Обложка прежняя, её утверждение перешло на эту версию, если оно было.','rebuilt'=>'Обложка пересобрана на том же фоне, прежнее утверждение на неё не перешло.','line'=>'Фон прежний. Напишите короткую строку для обложки и соберите её: блок Editorial cover ниже.','background'=>'Выбранный фон прежний.','choose'=>'Фон для этой версии ещё не выбран.'][$r['cover']]??'').'</p>';}
 if(empty($r['changes'])){return;}
 echo '<details class="cdca-owner-changes"><summary>Что изменено: '.esc_html((string)count($r['changes'])).(!empty($r['text_from_ai'])?' · текст взят у ИИ':'').(empty($r['training_allowed'])?' · в обучение нельзя':'').'</summary><dl>';
 foreach($r['changes'] as $c){echo '<dt>'.esc_html(CDCA_Owner_Edit::name($c['place'])).'</dt><dd><del>'.esc_html($c['was']).'</del></dd><dd><ins>'.esc_html($c['now']!==''?$c['now']:'(убрано)').'</ins></dd>';}echo '</dl></details>';
}
/** $open: the form is about a refusal and nothing else, so the reasons are there from the start. */
function cdca_owner_reason_fields(bool $open=false): void {
 echo '<fieldset class="cdca-owner-reason"'.($open?'':' hidden disabled').'><legend>Причина</legend>';foreach(CDCA_Owner_Edit::REASONS as $k=>$label){echo '<label><input type="radio" name="reason" value="'.esc_attr($k).'" required> '.esc_html($label).'</label>';}
 echo '<label class="cdca-owner-words">Пояснение, если нужно<textarea name="reason_words" rows="3" maxlength="1000"></textarea></label></fieldset>';
}
function cdca_owner_history($store,int $job): void {
 if(!class_exists('CDCA_C2_JSON',false)){return;}$rows=CDCA_Owner_Edit::kept($store,$job,['owner_reason']);if(!$rows){return;}
 echo '<h4>Причины решений</h4><ul>';foreach($rows as $r){echo '<li>'.esc_html(gmdate('c',$r['created']).' · '.($r['decision']==='rejected'?'Отказ':'На переписывание').($r['version']?', версия '.$r['version']:'').' · '.(CDCA_Owner_Edit::REASONS[$r['reason']]??$r['reason']).($r['words']!==''?' · '.$r['words']:'')).'</li>';}echo '</ul>';
}
/** @return array{0:int,1:int,2:int,3:string} job, revision, version, hash of a form of the owner */
function cdca_owner_request(array $v): array {
 cdca_need(cdca_stage()&&current_user_can('manage_options'),'content_forbidden');foreach(['id','revision','version'] as $k){cdca_need(is_string($v[$k]??null)&&preg_match('/^[1-9]\d{0,9}$/D',$v[$k])===1,'content_nonce');}
 $id=(int)$v['id'];$version=(int)$v['version'];cdca_need(is_string($v['_wpnonce']??null)&&wp_verify_nonce($v['_wpnonce'],cdca_owner_nonce($id,$version)),'content_nonce');cdca_need(is_string($v['hash']??null)&&preg_match('/^[a-f0-9]{64}$/D',$v['hash'])===1,'stale_review');
 return [$id,(int)$v['revision'],$version,$v['hash']];
}
function cdca_owner_edit_submit(array $v): int {$r=cdca_owner_request($v);cdca_need(is_array($v['texts']??null)&&count($v['texts'])<=40,'edit_nothing');return CDCA_Owner_Edit::save(new CDCA_Store(),$r[0],$r[1],$r[2],$r[3],$v['texts'],($v['from_ai']??'')==='1');}
function cdca_owner_restore_submit(array $v): int {$r=cdca_owner_request($v);cdca_need(is_string($v['from']??null)&&preg_match('/^[1-9]\d{0,9}$/D',$v['from'])===1,'restore_version');return CDCA_Owner_Edit::restore(new CDCA_Store(),$r[0],$r[1],$r[2],$r[3],(int)$v['from']);}
function cdca_owner_edit_hooks(): void {
 add_action('admin_enqueue_scripts',static function(){if(($_GET['page']??'')!=='cyberdat-content'){return;}$main=dirname(__DIR__).'/cyberdat-content.php';foreach(['css','js'] as $x){$file=dirname(__DIR__).'/assets/owner-edit.'.$x;$url=plugins_url('assets/owner-edit.'.$x,$main);if($x==='css'){wp_enqueue_style('cdca-owner-edit',$url,[],(string)filemtime($file));}else{wp_enqueue_script('cdca-owner-edit',$url,[],(string)filemtime($file),true);}}});
 // The script of the page asks for JSON: a refused text stays where the owner typed it.
 add_action('admin_post_cdca_owner_edit',static function(){try{$n=cdca_owner_edit_submit(wp_unslash($_POST));wp_send_json(['ok'=>true,'version'=>$n]);}catch(Throwable $e){cdca_owner_log($e);wp_send_json(['ok'=>false,'message'=>CDCA_Owner_Edit::message($e)],409);}});
 add_action('admin_post_cdca_owner_restore',static function(){try{$v=wp_unslash($_POST);cdca_owner_restore_submit($v);wp_safe_redirect(cdca_admin_job_url((int)$v['id']));exit;}catch(Throwable $e){cdca_owner_log($e);wp_die(esc_html(CDCA_Owner_Edit::message($e)),'Content Queue',['response'=>409,'back_link'=>true]);}});
}
function cdca_owner_log(Throwable $e): void {error_log('CyberDat C2 owner edit refused code='.(preg_match('/^[A-Za-z_]{3,64}/',$e->getMessage(),$m)?$m[0]:get_class($e)));}
