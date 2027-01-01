<?php
/**
 * One button on the card of a ready article (owner 31.12): one press approves the cover, approves the article and takes the next free
 * time, in one transaction. Exactly what the page showed is approved: version, hash of the text and signature of the cover come with
 * the form. Nothing here goes round a check: the approval is the transition of the queue, the release is the one of the schedule.
 */
defined('ABSPATH') || exit;
final class CDCA_One_Button {
 private const DRAFT=['draft_ready','in_review'];
 private const LINE=['COVER_LINE_REQUIRES_EDIT','COVER_LAYOUT_REQUIRES_EDIT','COVER_PANEL_TEXT_TOO_LONG','COVER_GLASS_FACTS_REQUIRED'];
 /** Notes a redirect may bring to the card. Anything else is not shown. */
 public const NOTES=[
  'stale'=>'Статья обновилась, посмотрите ещё раз.',
  'taken'=>'Время на кнопке успели занять. Статья встала на ближайшее свободное.',
  'passed'=>'Время на кнопке уже прошло. Статья встала на ближайшее свободное.',
  'busy'=>'Сервер занят публикацией другой статьи. Нажмите ещё раз через минуту.',
  'calendar'=>'Свободного времени нет: календарь заполнен на 90 дней вперёд.',
  'off'=>'Публикация выключена, поэтому выпустить статью сейчас нельзя.',
  'out'=>'Статья уже вышла.',
  'test'=>'Это тестовая бронь: она не меняется и не выходит.',
  'line_long'=>'Строка не помещается на обложке. Сократите её.',
  'line_bad'=>'В строке для обложки должно быть от 1 до 60 знаков, без многоточия и угловых скобок.',
  'cover'=>'Обложка не собралась. Выберите фон ещё раз; если не поможет, напишите администратору.',
  'cover_first'=>'Сначала утвердите обложку этой версии.',
  'preview'=>'Черновик WordPress этой статьи удалён или изменён. Уберите его из корзины или нажмите Preview as WordPress draft.',
  'file'=>'Файл обложки не прошёл проверку. Соберите обложку заново.',
  'changed'=>'Черновик статьи в WordPress изменили вручную, поэтому она не вышла.',
  'category'=>'На сайте нет рубрики для этой статьи. Её создают в WordPress: Posts, Categories.',
  'facts'=>'Проверка фактов этой версии не пройдена. Напишите статью заново.',
  'research'=>'Запись в Research изменилась. Обновите страницу.',
  'decision'=>'Решение не выбрано или не подтверждено. Статус статьи не изменился.',
  'reason'=>'Выберите причину.',
  'reason_long'=>'Пояснение длиннее 1000 знаков.',
  'rewrite'=>'Статью с черновиком возвращает в работу кнопка «Написать заново».',
  'expired'=>'Страница открыта слишком давно. Вот свежая, нажмите ещё раз.',
  'forbidden'=>'Это может сделать только владелец.',
  'system'=>'Не получилось, ничего не изменилось. Нажмите ещё раз; если не поможет, напишите администратору.',
 ];
 private const CODES=[
  'stale_review'=>'stale','invalid_transition'=>'stale','one_stale'=>'stale','review_input'=>'decision','decision_confirmation_required'=>'decision','preview_input'=>'stale','INPUT_CHANGED'=>'stale','DRAFT_NOT_READY'=>'stale','publication_stale'=>'stale','publication_version_changed'=>'stale','publication_not_reviewable'=>'stale','publication_not_approved'=>'stale','cover_line_changed_rebuild_first'=>'cover','cover_template_changed_rebuild_first'=>'cover',
  'publication_busy'=>'busy','COVER_BUSY'=>'busy','RATE_LIMITED'=>'busy','publication_slot_conflict'=>'busy','publication_calendar_full'=>'calendar','one_off'=>'off','one_out'=>'out','publication_already_reserved'=>'out','publication_test_only'=>'test','one_test'=>'test',
  'COVER_LINE_INVALID'=>'line_bad','COVER_LINE_REQUIRES_EDIT'=>'line_long','COVER_LAYOUT_REQUIRES_EDIT'=>'line_long','COVER_PANEL_TEXT_TOO_LONG'=>'line_long','COVER_GLASS_FACTS_REQUIRED'=>'line_long',
  'COVER_EDITOR_APPROVAL_REQUIRED'=>'cover_first','ILLUSTRATION_REQUIRED'=>'cover_first','COVER_REBUILD_REQUIRED'=>'cover','publication_approved_cover_required'=>'cover_first',
  'preview_link_not_editable'=>'preview','preview_duplicate_links'=>'preview','preview_link_integrity'=>'preview','illustration_featured_missing'=>'preview','publication_asset_integrity'=>'file','COVER_INTEGRITY'=>'file','publication_post_changed'=>'changed',
  'preview_category_missing'=>'category','publication_unverified'=>'facts','illustration_unverified_draft'=>'facts','publication_snapshot'=>'facts','COVER_SNAPSHOT'=>'facts','research_changed'=>'research','reason_required'=>'reason','reason_long'=>'reason_long','use_rewrite'=>'rewrite',
  'content_nonce'=>'expired','preview_nonce'=>'expired','content_forbidden'=>'forbidden','preview_forbidden'=>'forbidden','publication_forbidden'=>'forbidden','publication_owner_required'=>'forbidden','publication_approval_revoked'=>'forbidden',
 ];
 /** The note for an error; the code itself goes to the log only. */
 public static function note(Throwable $e): string {return self::CODES[$e->getMessage()]??'system';}
 /** Why the timer did not publish an article. */
 public static function reason(string $code): string {return self::NOTES[self::CODES[$code]??'']??'Внутренняя ошибка сервера.';}
 public static function log(int $job,Throwable $e): void {error_log('CyberDat C2 card action refused job='.$job.' code='.(preg_match('/^[A-Za-z_]{3,64}$/D',$e->getMessage())?$e->getMessage():get_class($e)).' line='.$e->getLine());}

 // ---- what the card says
 public static function when(int $stamp,int $now): string {
  $zone=new DateTimeZone(CDCA_Publication_Policy::ZONE);$at=(new DateTimeImmutable('@'.$stamp))->setTimezone($zone);$today=(new DateTimeImmutable('@'.$now))->setTimezone($zone);$day=$at->format('Y-m-d');
  return ($day===$today->format('Y-m-d')?'сегодня':($day===$today->modify('+1 day')->format('Y-m-d')?'завтра':$at->format($at->format('Y')===$today->format('Y')?'d.m':'d.m.Y'))).' в '.$at->format('H:i');
 }
 /** A saved article of the present format, whose cover and time one press can settle. */
 public static function covers(array $job,?array $version): bool {return $version!==null&&class_exists('CDCA_Publications',false)&&!(int)$job['is_test']&&!(int)$version['is_mock']&&in_array($job['status'],[...self::DRAFT,'approved','rejected'],true)&&function_exists('cdca_images_v4')&&cdca_images_v4($version);}
 /** The reservation; null also where the table was never installed. */
 public static function row(CDCA_Publications $p,int $job): ?array {$db=$p->store->db;return $db->get_var($db->prepare('SHOW TABLES LIKE %s',$db->esc_like($p->table())))===$p->table()?$p->read($job):null;}
 private static function test(CDCA_Publications $p,?array $row): bool {return $row!==null&&!empty($p->payload($row)['staging_test_only']);}
 /**
  * The cover of this version as it is, or why there is none.
  * @return array{state:?array,url:string,alt:string,why:string,line:?string}  line: the text of the field when the owner can help with it
  */
 public static function cover(CDCA_Store $s,array $job,array $version): array {
  $id=(int)$job['id'];$v=(int)$version['version'];$hash=$version['document_hash'];$out=['state'=>null,'url'=>'','alt'=>'','why'=>'','line'=>null];
  if(!cdca_cover_active()){return ['why'=>'Сборка обложек выключена.']+$out;}
  if(cdca_admin_version_snapshot($s,$id,json_decode($version['quality'],true))===null){return ['why'=>'Источник этой версии не прошёл проверку целостности. Напишите статью заново.']+$out;}
  try{if(in_array($job['status'],self::DRAFT,true)){cdca_cover_named($s,$id,$v,$hash);}$i=cdca_cover_info($s,$id,$v,$hash);return ['state'=>$i['state'],'url'=>$i['url'],'alt'=>$i['alt']]+$out;}catch(Throwable $e){/* the reason is found below */}
  if(!in_array($job['status'],self::DRAFT,true)){return $out;}
  try{
   $images=cdca_images_service($s);
   try{$chosen=$images->selected($id,$v,$hash,true);}catch(CDCA_C2_Error $e){if($e->getMessage()!=='ILLUSTRATION_REQUIRED'){throw $e;}return ['why'=>$images->variants($id,$v,$hash)?'Фон не выбран. Нажмите на картинку, обложка соберётся сразу.':'Картинок для этой версии ещё нет. Когда воркер их пришлёт, обложка соберётся сама.']+$out;}
   $out['url']=cdca_images_url($id,$v,$hash,$chosen['selection']['batch_id'],$chosen['selection']['variant_id']);$out['alt']=$chosen['variant']['alt'];
   [$line,$code]=cdca_cover_service($s)->trial($id,$v,$hash);
   if($code===''){return ['why'=>'Обложка этой версии ещё не собрана.','line'=>$line]+$out;}
   if($code==='COVER_LINE_INVALID'){return ['why'=>'Обложка не собралась: у статьи нет короткой строки для неё. Напишите строку, до 60 знаков.','line'=>$line]+$out;}
   if(in_array($code,self::LINE,true)){return ['why'=>'Обложка не собралась: строка не помещается. Сократите её.','line'=>$line]+$out;}
   return ['why'=>self::NOTES['cover']]+$out;
  }catch(Throwable $e){self::log($id,$e);return ['why'=>self::NOTES['cover']]+$out;}
 }
 /** @return array{kind:string,...} draft, set (has a time), approved (has none), out, error, rejected, test, broken */
 public static function look(CDCA_Store $s,array $job,array $version,string $refused=''): array {
  $p=new CDCA_Publications($s);$on=CDCA_Publications::enabled();$row=self::row($p,(int)$job['id']);$out=['enabled'=>$on,'cover'=>self::cover($s,$job,$version),'slot'=>0,'why'=>''];
  try{$test=self::test($p,$row);}catch(Throwable $e){self::log((int)$job['id'],$e);return ['kind'=>'broken']+$out;}if($test){return ['kind'=>'test','slot'=>(int)$row['scheduled_at']]+$out;}
  if($row!==null&&$row['status']==='published'){return ['kind'=>'out','slot'=>(int)$row['published_at'],'post'=>(int)$row['post_id']]+$out;}
  if($job['status']==='rejected'){$told=CDCA_Owner_Edit::kept($s,(int)$job['id'],['owner_reason'])[0]['reason']??'';return ['kind'=>'rejected','why'=>CDCA_Owner_Edit::REASONS[$told]??'']+$out;}
  if($job['status']==='approved'){
   if($row!==null&&$row['status']==='scheduled'){return ['kind'=>'set','slot'=>(int)$row['scheduled_at']]+$out;}
   if($row!==null&&$row['status']==='error'){return ['kind'=>'error','why'=>self::reason($row['last_error'])]+$out;}
   return ['kind'=>'approved']+$out;
  }
  $why=$out['cover']['state']===null?$out['cover']['why']:'';
  if((json_decode($version['quality'],true)['server_checks']['facts_valid']??null)!==true){$why=self::NOTES['facts'];}
  if($on){
   if(!current_user_can('publish_posts')){$why=self::NOTES['forbidden'];}
   try{$out['slot']=CDCA_Publication_Policy::next($s->now(),CDCA_Publications::slots(),$p->occupied());}catch(CDCA_Error $e){$why=$why?:self::NOTES[self::note($e)];}
  }
  return ['kind'=>'draft','why'=>$refused!==''?'':$why,'ready'=>$why===''&&$refused==='']+$out;
 }

 // ---- the presses
 private static function latest(CDCA_Store $s,int $job): ?array {$v=$s->db->get_row($s->db->prepare("SELECT version,document_hash FROM {$s->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1 FOR UPDATE",$job),ARRAY_A);cdca_need(!$s->db->last_error,'content_read');return $v;}
 /** The second of two presses finds everything done by the first one. */
 private static function done(CDCA_Store $s,int $job,int $version,string $hash,string $signature): bool {
  if($s->read($job)['status']!=='approved'){return false;}$v=self::latest($s,$job);if(!$v||(int)$v['version']!==$version||!hash_equals($v['document_hash'],$hash)){return false;}
  try{return hash_equals(cdca_cover_service($s)->current($job,$version,$hash,true)['signature'],$signature);}catch(Throwable $e){return false;}
 }
 /** Cover, article and time in one transaction. Returns '' or a note for the card. */
 public static function approve(CDCA_Store $s,int $job,int $revision,int $version,string $hash,string $signature,int $shown): string {
  $p=new CDCA_Publications($s);$undo=null;$actor='user:'.get_current_user_id();
  return $p->lock(static function()use($s,$p,$job,$revision,$version,$hash,$signature,$shown,$actor,&$undo): string {
   cdca_need(!self::test($p,self::row($p,$job)),'one_test');
   try{$s->transition($job,'approved',$revision,$actor,null,static function(array $j)use($s,$p,$job,$version,$hash,$signature,$actor,&$undo): void {
    cdca_need(in_array($j['status'],self::DRAFT,true)&&!(int)$j['is_test'],'one_stale');
    $v=self::latest($s,$job);cdca_need($v&&(int)$v['version']===$version&&hash_equals($v['document_hash'],$hash),'one_stale');
    $covers=cdca_cover_service($s);try{$now=$covers->current($job,$version,$hash)['signature'];}catch(RuntimeException $e){if(self::note($e)==='busy'){throw $e;}self::log($job,$e);throw new CDCA_Error('one_stale');}
    cdca_need($signature!==''&&hash_equals($now,$signature),'one_stale');
    $undo=$covers->undo($job);$covers->approve($job,$version,$hash,$signature,get_current_user_id());cdca_images_featured($s,$job,$version,$hash);$s->event($job,'c2_cover_approved',$j['status'],$j['status'],$actor);
   });}catch(Throwable $e){
    if($undo!==null){try{$undo();}catch(Throwable $lost){error_log('CyberDat C2 one button: the cover state of job '.$job.' was not put back');}}
    foreach(cdca_preview_linked($s,$job) as $post){clean_post_cache((int)$post['ID']);}
    if(in_array($e->getMessage(),['stale_review','invalid_transition'],true)&&self::done($s,$job,$version,$hash,$signature)){return '';}
    throw $e;
   }
   if(!CDCA_Publications::enabled()||$shown===0){return '';}$slot=(int)$p->read($job)['scheduled_at'];return $slot===$shown?'':($shown<=$s->now()?'passed':'taken');
  },10);
 }
 /** For every approved article, urgent or not: the owner decides. */
 public static function now(CDCA_Store $s,int $job,int $revision): string {
  $p=new CDCA_Publications($s);
  return $p->lock(static function()use($s,$p,$job,$revision): string {
   $row=self::row($p,$job);if($row!==null&&$row['status']==='published'){return '';}cdca_need(!self::test($p,$row),'one_test');cdca_need(CDCA_Publications::enabled(),'one_off');
   $j=$s->read($job);cdca_need($j['status']==='approved'&&(int)$j['revision']===$revision,'one_stale');$p->now($job);return '';
  },10);
 }
 /** The article is a draft again and its time is free. */
 public static function cancel(CDCA_Store $s,int $job,int $revision): string {
  $p=new CDCA_Publications($s);
  return $p->lock(static function()use($s,$p,$job,$revision): string {
   $row=self::row($p,$job);cdca_need($row===null||$row['status']!=='published','one_out');cdca_need(!self::test($p,$row),'one_test');$j=$s->read($job);
   if(in_array($j['status'],self::DRAFT,true)&&(int)$j['revision']===$revision+1){return '';}
   cdca_need($j['status']==='approved'&&(int)$j['revision']===$revision,'one_stale');
   if($row!==null&&in_array($row['status'],['scheduled','error'],true)){$p->cancel($job,(int)$row['revision']);}else{$s->transition($job,'in_review',$revision,'user:'.get_current_user_id());}return '';
  },10);
 }
 public static function reject(CDCA_Store $s,int $job,int $revision,array $v): string {
  $p=new CDCA_Publications($s);
  return $p->lock(static function()use($s,$p,$job,$revision,$v): string {
   cdca_need(!self::test($p,self::row($p,$job)),'one_test');$j=$s->read($job);if($j['status']==='rejected'&&(int)$j['revision']===$revision+1){return '';}
   cdca_need(in_array($j['status'],self::DRAFT,true),'one_stale');$s->transition($job,'rejected',$revision,'user:'.get_current_user_id(),cdca_admin_reason_note($s,'rejected',$v));return '';
  },10);
 }
}
function cdca_one_nonce(int $job,int $version): string {return 'cdca_one_'.$job.'_'.$version;}
/** The form of the card. Returns a note for it, '' when the card itself says it all. */
function cdca_one_submit(array $v,?CDCA_Store $store=null): string {
 cdca_need(cdca_stage()&&current_user_can('manage_options'),'content_forbidden');cdca_need(($_SERVER['REQUEST_METHOD']??'')==='POST','content_forbidden');
 foreach(['id','revision','version'] as $k){cdca_need(is_string($v[$k]??null)&&preg_match('/^[1-9]\d{0,9}$/D',$v[$k])===1,'review_input');}[$id,$revision,$version]=[(int)$v['id'],(int)$v['revision'],(int)$v['version']];
 cdca_need(is_string($v['_wpnonce']??null)&&wp_verify_nonce($v['_wpnonce'],cdca_one_nonce($id,$version)),'content_nonce');$s=$store??new CDCA_Store();
 if(CDCA_Publications::enabled()){cdca_need(current_user_can('publish_posts'),'publication_forbidden');}
 $text=static fn(string $k,string $form): string=>is_string($v[$k]??null)&&preg_match($form,$v[$k])===1?$v[$k]:throw new CDCA_Error('one_stale');
 return match($v['operation']??''){
  'approve'=>CDCA_One_Button::approve($s,$id,$revision,$version,$text('hash','/^[a-f0-9]{64}$/D'),$text('signature','/^[a-f0-9]{64}$/D'),(int)$text('slot','/^\d{1,11}$/D')),
  'now'=>CDCA_One_Button::now($s,$id,$revision),'cancel'=>CDCA_One_Button::cancel($s,$id,$revision),'reject'=>CDCA_One_Button::reject($s,$id,$revision,$v),
  default=>throw new CDCA_Error('review_input'),
 };
}
/** Back to the card, with a note above its button when there is something to say. */
function cdca_one_back(int $job,string $note=''): string {
 $url=preg_replace('/#.*$/s','',cdca_admin_decision_url($job));return ($note===''?$url:add_query_arg(['cdca_note'=>$note,'cdca_job'=>$job],$url)).'#decision-'.$job;
}
function cdca_one_hooks(): void {
 add_action('admin_post_cdca_one',static function(){$v=wp_unslash($_POST);$id=is_string($v['id']??null)?(int)$v['id']:0;
  $decided=false;try{$note=cdca_one_submit($v);$decided=in_array($v['operation'],['approve','reject'],true);}catch(CDCA_Source_Refused $e){$note='';/* the card says why */}catch(Throwable $e){CDCA_One_Button::log($id,$e);$note=CDCA_One_Button::note($e);}
  wp_safe_redirect($decided?CDCA_Queue_List::after($id,$note):cdca_one_back($id,$note));exit;});
}

// ---- the card
function cdca_one_form(array $job,array $version,string $operation,string $inside,string $class=''): void {
 echo '<form class="cdca-one-form'.($class===''?'':' '.$class).'" data-cdca-one method="post" action="'.esc_url(admin_url('admin-post.php')).'">';
 foreach(['action'=>'cdca_one','operation'=>$operation,'id'=>$job['id'],'revision'=>$job['revision'],'version'=>$version['version'],'_wpnonce'=>wp_create_nonce(cdca_one_nonce((int)$job['id'],(int)$version['version']))] as $k=>$value){echo '<input type="hidden" name="'.esc_attr($k).'" value="'.esc_attr((string)$value).'">';}
 wp_referer_field();echo $inside.'</form>';
}
/** The button, or what became of it. $top: the block under the cover, which also says what stands in the way. */
function cdca_one_actions(CDCA_Store $s,array $job,array $version,array $look,bool $top): void {
 $now=$s->now();$when=$look['slot']?CDCA_One_Button::when($look['slot'],$now):'';$press=static fn(string $label,string $class='button')=>'<button type="submit" class="'.$class.'">'.esc_html($label).'</button>';$say=static function(string $text,string $class=''): void {echo '<p class="cdca-one-line'.$class.'" role="status">'.esc_html($text).'</p>';};
 if($look['kind']==='test'){$say('Тестовая бронь. Она не меняется и не выходит.');return;}
 if($look['kind']==='broken'){$say('Запись о публикации повреждена. Напишите администратору.',' is-wrong');return;}
 if($look['kind']==='out'){
  $live=$look['post']&&get_post_status($look['post'])==='publish';
  echo '<p class="cdca-one-line is-out" role="status">'.esc_html('Вышла '.(new DateTimeImmutable('@'.$look['slot']))->setTimezone(new DateTimeZone(CDCA_Publication_Policy::ZONE))->format('d.m в H:i')).($live?' <a href="'.esc_url(get_permalink($look['post'])).'" target="_blank" rel="noopener">Открыть статью</a>':esc_html('. Сейчас на сайте её нет: статью сняли в WordPress.')).'</p>';return;
 }
 if($look['kind']==='rejected'){$say('Отклонена'.($look['why']===''?'':'. Причина: '.mb_strtolower($look['why'])).'.');return;}
 if($look['kind']!=='draft'){
  $late=$look['kind']==='set'&&$look['slot']<$now-180;
  if($look['kind']==='error'){$say('Статья не вышла. '.$look['why'],' is-wrong');}
  elseif($look['kind']==='approved'){$say($look['enabled']?'Утверждена, но времени выхода у неё нет. Сама она не выйдет.':'Утверждена. Публикация выключена, сама статья не выйдет.');}
  elseif(!$look['enabled']){$say('Утверждена, её время '.$when.'. Публикация выключена, сама статья не выйдет.');}
  elseif($late){$say('Должна была выйти '.$when.', но не вышла: таймер публикации не работает.',' is-wrong');}
  else{$say('Выйдет '.$when);}
  echo '<div class="cdca-one-row">';if($look['enabled']&&current_user_can('publish_posts')){cdca_one_form($job,$version,'now',$press('Опубликовать сейчас'));}cdca_one_form($job,$version,'cancel',$press('Отменить'));echo '</div>';return;
 }
 $ready=$look['ready'];$label=$look['enabled']?($look['slot']?'Утвердить, выйдет '.$when:'Утвердить'):'Утвердить (публикация выключена)';
 echo '<div class="cdca-one-row">';
 if($ready){cdca_one_form($job,$version,'approve','<input type="hidden" name="hash" value="'.esc_attr($version['document_hash']).'"><input type="hidden" name="signature" value="'.esc_attr($look['cover']['state']['signature']).'"><input type="hidden" name="slot" value="'.esc_attr((string)$look['slot']).'">'.$press($label,'button button-primary cdca-one-main'),'is-main');}
 else{echo '<button type="button" class="button button-primary cdca-one-main" disabled>'.esc_html($label).'</button>';}
 ob_start();cdca_owner_reason_fields(true);$reasons=ob_get_clean();
 echo '<details class="cdca-one-reject"><summary class="button">Отклонить</summary>';cdca_one_form($job,$version,'reject',$reasons.$press('Отклонить статью'));echo '</details></div>';
 if($look['why']!==''){echo '<p class="cdca-one-why" role="note">'.esc_html($look['why']).($top?'':' <a href="#decision-'.esc_attr((string)$job['id']).'">Показать обложку</a>').'</p>';}
 if($top&&$look['cover']['line']!==null){
  $typed=get_transient(cdca_one_line_key((int)$job['id']));$line=is_string($typed)?$typed:$look['cover']['line'];$field='cdca-line-'.$job['id'];
  echo '<form class="cdca-one-cover-line" method="post" action="'.esc_url(admin_url('admin-post.php')).'">';foreach(['action'=>'cdca_cover_edit','operation'=>'rebuild','cover_template'=>'auto','job'=>$job['id'],'version'=>$version['version'],'hash'=>$version['document_hash'],'_wpnonce'=>wp_create_nonce('cdca_cover_edit_'.$job['id'].'_'.$version['version'])] as $k=>$value){echo '<input type="hidden" name="'.esc_attr($k).'" value="'.esc_attr((string)$value).'">';}wp_referer_field();
  echo '<label for="'.esc_attr($field).'">Строка на обложке, по-английски, до 60 знаков</label><input id="'.esc_attr($field).'" name="line" lang="en" required maxlength="60" value="'.esc_attr($line).'"><button type="submit" class="button">Собрать обложку</button></form>';
 }
}
/** A line that did not fit comes back to its field. */
function cdca_one_line_key(int $job): string {return 'cdca_line_'.$job.'_'.get_current_user_id();}
/** Cover, button and backgrounds: the first thing on the card. */
function cdca_one_top(CDCA_Store $s,array $job,array $version,array $look,array $source): void {
 $id=(int)$job['id'];$note=($_GET['cdca_job']??'')===(string)$id&&is_string($_GET['cdca_note']??null)?(CDCA_One_Button::NOTES[$_GET['cdca_note']]??''):'';$c=$look['cover'];
 echo '<div class="cdca-one is-top" id="decision-'.esc_attr((string)$id).'">';
 if($note!==''){echo '<p class="cdca-one-note" role="alert">'.esc_html($note).'</p>';}
 echo $c['url']!==''?'<img class="cdca-one-cover" width="1600" height="900" src="'.esc_url($c['url']).'" alt="'.esc_attr($c['alt']).'">':'<div class="cdca-one-cover is-empty">Обложки пока нет</div>';
 $refused=$source['look']['refused']!=='';if($refused){echo $source['html'];}
 if(current_user_can('manage_options')){cdca_one_actions($s,$job,$version,$look,true);}
 if(!$refused&&$source['html']!==''){echo '<p class="cdca-one-source"><a href="#source-'.esc_attr((string)$id).'">'.esc_html($source['look']['rows']?'После написания источник обновился: что изменилось':'О сравнении с источником').'</a></p>';}
 cdca_images_picker($s,$id,$version);echo '</div>';
}
/** Once more under the text, with everything that changed at the source. */
function cdca_one_bottom(CDCA_Store $s,array $job,array $version,array $look,array $source): void {
 $id=(int)$job['id'];echo '<div class="cdca-one" id="source-'.esc_attr((string)$id).'">'.$source['html'];if(current_user_can('manage_options')){cdca_one_actions($s,$job,$version,$look,false);}echo '</div>';
}
