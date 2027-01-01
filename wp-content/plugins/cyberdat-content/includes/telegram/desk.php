<?php
/**
 * The desk between the queue and Telegram. It has no token and no network: what should stand in the chat goes as files into out/, the
 * service beside it sends them and puts presses and answers into in/. A press does what CDCA_One_Button does for the card on the site;
 * there is no second way to approve, release, cancel or refuse. Whatever happens here, the button on the site goes on working.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_TG_Desk {
 public const ACTOR='владелец, Telegram';
 /** Without a translation the article comes in English after this long. */
 private const WAIT_S=1800;
 /** The message was deleted in the chat: it comes again this many times, not for ever. */
 private const AGAIN=2;
 private const PRESS='/^p-[0-9]{1,20}\.json$/D',RESULT='/^r-[0-9a-f]{32}\.json$/D';
 private CDCA_TG_Store $t;
 public function __construct(private CDCA_Store $s,private string $spool) {$this->t=new CDCA_TG_Store($s);}
 public static function spool(): string {return defined('CDCA_TELEGRAM_SPOOL')?CDCA_TELEGRAM_SPOOL:'/var/lib/cyberdat-c2-telegram';}

 // ---- one round of work
 public function arrived(): bool {foreach(@scandir($this->spool.'/in')?:[] as $f){if(preg_match(self::PRESS,$f)||preg_match(self::RESULT,$f)){return true;}}return false;}
 /** The answers of Telegram first, then the presses in their order. Returns the jobs that have to be looked at at once. */
 public function receive(): array {
  $files=@scandir($this->spool.'/in')?:[];natsort($files);$jobs=[];$results=preg_grep(self::RESULT,$files);$presses=preg_grep(self::PRESS,$files);
  foreach([...$results,...$presses] as $f){$path=$this->spool.'/in/'.$f;
   try{$v=!is_link($path)&&is_file($path)&&filesize($path)<=65536?json_decode((string)file_get_contents($path),true,16):null;$job=!is_array($v)?null:(in_array($f,$results,true)?$this->result($v):$this->press($v));if($job){$jobs[$job]=$job;}}
   catch(Throwable $e){if(self::outage($e)){throw $e;}self::log(0,$e);}
   @unlink($path);
  }
  return array_values($jobs);
 }
 /** A database that is away for a minute must not lose a press: the file stays and is read again. */
 private static function outage(Throwable $e): bool {return in_array($e->getMessage(),['telegram_database','content_database','content_read'],true);}
 private static function log(int $job,Throwable $e): void {error_log('CyberDat Telegram: job='.$job.' code='.(preg_match('/^[A-Za-z_]{3,64}$/D',$e->getMessage())?$e->getMessage():get_class($e)).' line='.basename($e->getFile()).':'.$e->getLine());}
 /** Every article that has a message, or should get one. */
 public function round(): void {
  update_option(CDCA_TG_Store::ALIVE,(int)@filemtime($this->spool.'/alive'),false);$p=$this->s->p;
  $ids=$this->t->rows("SELECT j.id FROM {$p}jobs j LEFT JOIN {$p}tg_messages m ON m.job_id=j.id WHERE j.is_test=0 AND ((m.job_id IS NULL AND j.status IN ('draft_ready','in_review')) OR (m.job_id IS NOT NULL AND m.closed<>j.revision)) ORDER BY j.id LIMIT 200");
  foreach($ids as $r){$this->tell((int)$r['id']);}
 }
 /** One article that cannot be told must not keep the others back. */
 public function tell(int $job): void {
  try{$this->sync($job);}catch(Throwable $e){if(self::outage($e)){throw $e;}self::log($job,$e);}
 }

 // ---- what should stand in the chat
 public function sync(int $job): void {
  if(in_array($job,CDCA_TG_Store::HELD,true)){return;}$j=$this->s->read($job);$v=$this->t->version($job);$m=$this->t->message($job);$now=$this->s->now();
  if(!$v||(int)$j['is_test']){return;}$written=$this->t->written($job,(int)$v['version']);$open=CDCA_TG_Store::draft($j);
  if($m!==null&&$m['body']['pending']!==null){$this->lost($m,$now);return;}
  if($m===null||($open&&$m['version']!==$written)){
   if(!$open||!$this->t->covers($j,$v)){return;}
   $m=['job_id'=>$job,'version'=>$written,'seen'=>$now,'closed'=>0,'body'=>['parts'=>[],'pending'=>null,'ask'=>false,'note'=>'','again'=>0,'old'=>$m===null?null:self::last($m['body']['parts'])]];$this->t->save($m);
  }
  $sent=(bool)$m['body']['parts'];if(!$sent&&!$open){if($m['closed']!==(int)$j['revision']){$m['closed']=(int)$j['revision'];$this->t->save($m);}return;}
  $view=$this->view($j,$v,$m,$sent,$now);if($view===null){return;}
  [$parts,$final]=$view;$calls=$this->calls($m,$parts);
  if($calls){
   $id=bin2hex(random_bytes(16));$before=$m;$m['body']['pending']=['id'=>$id,'at'=>$now,'calls'=>array_map(static fn($c)=>$c['mark'],$calls)];$m['body']['old']=null;$m['body']['stale']=[];$m['closed']=0;$this->t->save($m);
   try{$this->put($id,array_map(static fn($c)=>array_diff_key($c,['mark'=>1]),$calls),$sent?'1':'2');}catch(Throwable $e){$this->t->save($before);throw $e;}return;
  }
  $closed=$final?(int)$j['revision']:0;if($closed!==$m['closed']){$m['closed']=$closed;$this->t->save($m);}
 }
 /** @return array{0:list<array>,1:bool}|null  null: nothing to send yet; the second value: this will not change any more */
 private function view(array $j,array $v,array $m,bool $sent,int $now): ?array {
  $job=(int)$j['id'];$known=['draft_ready','in_review','approved','rejected'];
  if(!in_array($j['status'],$known,true)){return [$this->only($m,'Статья отправлена на новое написание. Новая версия придёт отдельным сообщением.'),false];}
  if(!$this->t->covers($j,$v)){return null;}
  $source=['refused'=>'','rows'=>[]];if(CDCA_TG_Store::draft($j)){$source=cdca_admin_source($this->s,$j)['look'];}
  $look=CDCA_One_Button::look($this->s,$j,$v,$source['refused']);if($look['kind']==='test'){return null;}
  $article=$this->t->article($v);cdca_need($article!==null,'telegram_article');$ru=$this->t->russian($v,$article);$late=$now-$m['seen']>=self::WAIT_S;
  if(!$sent){
   if($look['cover']['state']===null&&!$late){return null;}
   // The drafts from before the switch come with their translation only: ten a night, not all at once in English.
   if($ru===null&&(!$late||(int)$v['created']<(int)get_option(CDCA_TG_Store::SINCE,0))){return null;}
  }
  $notes=[];$edited=CDCA_TG_Store::owned($v);
  if($ru===null){$notes[]='Перевода нет, статья по-английски.';}elseif($ru['english']>0){$notes[]='Часть текста осталась по-английски: её перевод не сошёлся с оригиналом.';}
  if($edited){$notes[]='Текст изменён на сайте.'.($ru!==null&&$ru['edited']?' Перевод прежний, до этого изменения.':'');}
  [$end,$keys]=$this->state($j,$v,$m,$look,$source['refused'],$now);
  $draft=$look['kind']==='draft';
  $parts=CDCA_TG_Message::compose(['blocks'=>$ru['blocks']??$article['blocks'],'photo'=>$look['cover']['state']['signature']??($sent?self::photo($m):''),'notes'=>$notes,'marks'=>$draft?CDCA_TG_Message::marks($article['doc'],$article['snapshot']):[],'source'=>$draft?CDCA_TG_Message::source($source['rows']):[],'end'=>$end,'keys'=>$keys]);
  return [$parts,in_array($look['kind'],['out','rejected'],true)];
 }
 /** The end of the last message and its buttons. The words are those of the card on the site. */
 private function state(array $j,array $v,array $m,array $look,string $refused,int $now): array {
  $slot=(int)$look['slot'];$when=$slot?CDCA_One_Button::when($slot,$now):'';$b=['job_id'=>$j['id'],'version'=>$v['version'],'document_hash'=>$v['document_hash'],'signature'=>$look['cover']['state']['signature']??'','revision'=>$j['revision'],'slot'=>0];
  $key=fn(string $text,string $action,int $time=0,string $reason='')=>['text'=>$text,'callback_data'=>$this->t->token(['action'=>$action,'slot'=>$time,'reason'=>$reason]+$b)];
  $fix=['text'=>'✏️ Исправить','url'=>self::card((int)$j['id'])];$note=$m['body']['note']===''?[]:[$m['body']['note']];$name=($j['template']==='ai_news'?'AI News':'Cybersecurity').' · #'.$j['id'];
  switch($look['kind']){
   case 'broken':return [['Запись о публикации повреждена. Напишите администратору.'],[[$fix]]];
   case 'out':$live=$look['post']&&get_post_status($look['post'])==='publish';
    return [['Вышла '.(new DateTimeImmutable('@'.$slot))->setTimezone(new DateTimeZone(CDCA_Publication_Policy::ZONE))->format('d.m в H:i').($live?'':'. Сейчас на сайте её нет: статью сняли в WordPress.')],$live?[[['text'=>'Открыть статью','url'=>get_permalink($look['post'])]]]:[]];
   case 'rejected':return [['Отклонена'.($look['why']===''?'':'. Причина: '.mb_strtolower($look['why'])).'.'],[]];
   case 'set':$late=$look['enabled']&&$slot<$now-180;
    return [[$late?'Должна была выйти '.$when.', но не вышла: таймер публикации не работает.':($look['enabled']?'Выйдет '.$when:'Утверждена, её время '.$when.'. Публикация выключена, сама статья не выйдет.'),...$note],[[$key('Отменить','cancel')]]];
   case 'error':return [['Статья не вышла. '.$look['why'],...$note],[[$key('Отменить','cancel'),$fix]]];
   case 'approved':return [[$look['enabled']?'Утверждена, но времени выхода у неё нет. Сама она не выйдет.':'Утверждена. Публикация выключена, сама статья не выйдет.',...$note],[...($look['enabled']?[[$key('⚡ Сейчас','release')]]:[]),[$key('Отменить','cancel')]]];
  }
  if($m['body']['ask']){$rows=[];foreach(CDCA_Owner_Edit::REASONS as $k=>$text){$rows[]=$key($text,'reject',0,$k);}return [['Почему отклонить? '.$name],[...array_chunk($rows,2),[$key('← Назад','back')]]];}
  $no=[$key('✖️ Отклонить','ask'),$fix];
  if($refused!==''){return [['Утвердить нельзя. '.$name,$refused,...$note],[$no]];}
  if(!$look['ready']){return [['Утвердить пока нельзя. '.$name,$look['why'],...$note],[$no]];}
  if(!$look['enabled']){return [['Ждёт решения. '.$name,'Публикация выключена: после утверждения сама статья не выйдет.',...$note],[[$key('✅ Утвердить','approve')],$no]];}
  return [['Ждёт решения. '.$name,...$note],[[$key('✅ Выйдет '.preg_replace('/^сегодня /u','',$when),'approve',$slot),$key('⚡ Сейчас','now')],$no]];
 }
 public static function card(int $job): string {return admin_url('admin.php?page=cyberdat-content&job='.$job).'#decision-'.$job;}
 private static function photo(array $m): string {return $m['body']['parts'][0]['photo']??'';}
 private static function last(array $parts): ?int {return $parts?(int)end($parts)['id']:null;}
 /** The messages stay as they are, only the last one says what became of the article. */
 private function only(array $m,string $text): array {$parts=array_map(static fn($p)=>['same'=>true]+$p,$m['body']['parts']);$parts[count($parts)-1]=['kind'=>end($parts)['kind'],'html'=>CDCA_TG_Message::html($text),'plain'=>$text,'photo'=>$parts[count($parts)-1]['photo']??'','keys'=>[]];return $parts;}

 // ---- from what stands there to what should
 private static function sum(array $p): string {return cdca_hash([$p['kind'],$p['html'],$p['photo'],$p['keys']]);}
 private function calls(array $m,array $parts): array {
  $have=$m['body']['parts'];$out=[];
  if($m['body']['old']??null){$out[]=['mark'=>['part'=>-1],'method'=>'editMessageText','params'=>self::text('Есть новая версия статьи, она ниже.','Есть новая версия статьи, она ниже.',[])+['message_id'=>(int)$m['body']['old']]];}
  // What is told anew takes the place of what still stands there: one article, one cover in the chat.
  foreach($m['body']['stale']??[] as $id){$out[]=['mark'=>['part'=>-1],'method'=>'deleteMessage','params'=>['message_id'=>(int)$id]];}
  // A text cannot become a picture: when the cover came late, everything is sent anew and the old messages go.
  if($have&&$have[0]['kind']!==$parts[0]['kind']){foreach($have as $p){$out[]=['mark'=>['part'=>-1],'method'=>'deleteMessage','params'=>['message_id'=>(int)$p['id']]];}$have=[];}
  foreach($parts as $i=>$p){
   if(!empty($p['same'])){continue;}$sum=self::sum($p);$old=$have[$i]??null;if($old&&$old['sum']===$sum){continue;}
   $mark=['part'=>$i,'sum'=>$sum,'kind'=>$p['kind'],'photo'=>$p['photo'],'count'=>count($parts),'fresh'=>$old===null];$message=$old?['message_id'=>(int)$old['id']]:[];
   if($p['kind']==='text'){$out[]=['mark'=>$mark,'method'=>$old?'editMessageText':'sendMessage','params'=>$message+self::text($p['html'],$p['plain'],$p['keys']),'plain'=>$p['plain'],'quiet'=>$i>0];continue;}
   $caption=['caption'=>$p['html'],'parse_mode'=>'HTML'];
   if(!$old){$out[]=['mark'=>$mark,'method'=>'sendPhoto','params'=>$caption,'plain'=>$p['plain'],'photo'=>$p['photo'],'job'=>$m['job_id'],'quiet'=>false];}
   elseif($old['photo']!==$p['photo']){$out[]=['mark'=>$mark,'method'=>'editMessageMedia','params'=>$message+['media'=>['type'=>'photo']+$caption],'plain'=>$p['plain'],'photo'=>$p['photo'],'job'=>$m['job_id']];}
   else{$out[]=['mark'=>$mark,'method'=>'editMessageCaption','params'=>$message+$caption,'plain'=>$p['plain']];}
  }
  for($i=count($parts);$i<count($have);$i++){$out[]=['mark'=>['part'=>-1,'count'=>count($parts)],'method'=>'deleteMessage','params'=>['message_id'=>(int)$have[$i]['id']]];}
  return $out;
 }
 private static function text(string $html,string $plain,array $keys): array {return ['text'=>$html,'parse_mode'=>'HTML','link_preview_options'=>['is_disabled'=>true],'reply_markup'=>['inline_keyboard'=>$keys]];}

 // ---- the files
 /** $order: answers to a press 0, changes 1, new articles 2. */
 private function put(string $id,array $calls,string $order): void {
  foreach($calls as $i=>&$c){if(isset($c['photo'])){$name=$id.'-'.$i.'.jpg';$this->picture((int)$c['job'],$c['photo'],$this->spool.'/out/'.$name);$c['photo']=$name;unset($c['job']);}}unset($c);
  self::write($this->spool.'/out/'.$order.'-'.self::order().'-'.$id.'.json',cdca_json(['id'=>$id,'calls'=>$calls]));
 }
 /** In the order they were made, also within one second. */
 private static function order(): string {static $last=0;$last=max($last+1,(int)(microtime(true)*1e6));return sprintf('%016d',$last);}
 private static function write(string $path,string $data): void {$part=dirname($path).'/.'.bin2hex(random_bytes(6));cdca_need(@file_put_contents($part,$data)===strlen($data)&&@chmod($part,0660)&&@rename($part,$path),'telegram_spool');}
 /** The cover as Telegram takes it for sure: the site keeps WebP. */
 private function picture(int $job,string $signature,string $path): void {
  $v=$this->t->version($job);$service=cdca_cover_service($this->s);$c=$service->current($job,(int)$v['version'],$v['document_hash']);cdca_need(hash_equals($c['signature'],$signature),'telegram_cover');
  $im=@imagecreatefromstring((string)file_get_contents($service->file($c,'hero')['path']));cdca_need($im!==false,'telegram_cover');ob_start();$ok=imagejpeg($im,null,90);$data=(string)ob_get_clean();cdca_need($ok&&$data!=='','telegram_cover');self::write($path,$data);
 }
 /** The answers of Telegram to one file of ours. */
 private function result(array $v): ?int {
  $id=$v['id']??null;if(!is_string($id)||!preg_match('/^[0-9a-f]{32}$/D',$id)||!is_array($v['results']??null)){return null;}
  $r=$this->t->rows("SELECT job_id FROM {$this->s->p}tg_messages WHERE body LIKE %s",'%"id":"'.$id.'"%')[0]??null;if(!$r){return null;}$m=$this->t->message((int)$r['job_id']);$body=&$m['body'];
  if(($body['pending']['id']??'')!==$id){return null;}$gone=false;$count=null;$fresh=[];
  foreach($body['pending']['calls'] as $i=>$c){
   $a=$v['results'][$i]??null;$ok=($a['ok']??false)===true;$count=$c['count']??$count;if($c['part']<0){continue;}$old=$body['parts'][$c['part']]??null;
   if($ok){$fresh[$c['part']]=['id'=>(int)($a['message_id']??$old['id']??0),'sum'=>$c['sum'],'kind'=>$c['kind'],'photo'=>$c['photo']];continue;}
   if(($a['gone']??false)===true){$gone=true;continue;}
   error_log('CyberDat Telegram: job='.$m['job_id'].' Telegram refused a message, code '.(int)($a['code']??0));
   // Refused twice, with and without its form: not asked again until the text changes.
   if(!$c['fresh']&&$old){$fresh[$c['part']]=['sum'=>$c['sum']]+$old;}else{$gone=true;}
  }
  foreach($fresh as $i=>$p){$body['parts'][$i]=$p;}ksort($body['parts']);$body['parts']=array_values($body['parts']);if($count!==null){$body['parts']=array_slice($body['parts'],0,$count);}$body['pending']=null;
  if($gone){$body['again']++;$body['stale']=array_values(array_filter(array_map('intval',array_column($body['parts'],'id'))));$body['parts']=[];if($body['again']>self::AGAIN){$m['closed']=(int)$this->s->read($m['job_id'])['revision'];}}
  $this->t->save($m);return $m['closed']?null:$m['job_id'];
 }
 /** Our file is gone and its answer never came, so the disk lost one of them: the article is told anew. A file that waits, waits. */
 private function lost(array $m,int $now): void {
  $p=$m['body']['pending'];if($now-$p['at']<3600||glob($this->spool.'/out/*-'.$p['id'].'.json')||is_file($this->spool.'/in/r-'.$p['id'].'.json')){return;}$m['body']['pending']=null;$this->t->save($m);
 }

 // ---- a press
 /** @return int|null the job to look at at once */
 private function press(array $v): ?int {
  $query=$v['query']??null;$token=$v['token']??null;if(!is_string($query)||!preg_match('/^[0-9]{1,32}$/D',$query)||!is_string($token)){return null;}
  $b=$this->t->button($token);if($b===null){$this->answer($query,'Кнопка устарела. Откройте статью на сайте.',true);return null;}
  $job=(int)$b['job_id'];$m=$this->t->message($job);$latest=$this->t->version($job);
  if(in_array($job,CDCA_TG_Store::HELD,true)||$m===null||!$latest||(int)$latest['version']!==(int)$b['version']||!hash_equals($latest['document_hash'],$b['document_hash'])){$this->answer($query,CDCA_One_Button::NOTES['stale'],true);return $job;}
  $say='';$note='';$wrong=false;
  try{
   CDCA_Store::$through=self::ACTOR;$j=$this->s->read($job);$revision=(int)$b['revision'];
   if(in_array($b['action'],['ask','back'],true)){cdca_need(CDCA_TG_Store::draft($j)&&(int)$j['revision']===$revision,'one_stale');$m['body']['ask']=$b['action']==='ask';}
   else{
    $code=match($b['action']){
     'approve'=>CDCA_One_Button::approve($this->s,$job,$revision,(int)$b['version'],$b['document_hash'],$b['signature'],(int)$b['slot']),
     'now'=>$this->now($job,$revision,$b),'release'=>CDCA_One_Button::now($this->s,$job,$revision),
     'cancel'=>CDCA_One_Button::cancel($this->s,$job,$revision),
     'reject'=>CDCA_One_Button::reject($this->s,$job,$revision,['reason'=>$b['reason'],'reason_words'=>'']),
     default=>throw new CDCA_Error('review_input')};
    $m['body']['ask']=false;$note=$code===''?'':CDCA_One_Button::NOTES[$code];$say=$note!==''?$note:match($b['action']){'cancel'=>'Отменено, статья снова ждёт решения.','reject'=>'Отклонена.','now','release'=>'Вышла.',default=>$this->said($job)};
   }
  }catch(CDCA_Source_Refused $e){$say='Утвердить нельзя. '.$e->getMessage();$wrong=true;}
  catch(Throwable $e){if(self::outage($e)){throw $e;}CDCA_One_Button::log($job,$e);$code=CDCA_One_Button::note($e);$say=CDCA_One_Button::NOTES[$code];$note=$code==='stale'?'':$say;$wrong=true;}
  finally{CDCA_Store::$through='';}
  $m['body']['note']=$note;$m['closed']=0;$this->t->save($m);$this->answer($query,$say,$wrong);return $job;
 }
 /** «Сейчас» on a draft: the approval of the button and the release after it. When only the release fails, the article keeps its time. */
 private function now(int $job,int $revision,array $b): string {
  cdca_need(CDCA_Publications::enabled(),'one_off');CDCA_One_Button::approve($this->s,$job,$revision,(int)$b['version'],$b['document_hash'],$b['signature'],0);return CDCA_One_Button::now($this->s,$job,$revision+1);
 }
 private function said(int $job): string {$row=CDCA_Publications::enabled()?(new CDCA_Publications($this->s))->read($job):null;return $row&&$row['status']==='scheduled'?'Выйдет '.CDCA_One_Button::when((int)$row['scheduled_at'],$this->s->now()).'.':'Утверждена.';}
 private function answer(string $query,string $text,bool $alert): void {$this->put(bin2hex(random_bytes(16)),[['method'=>'answerCallbackQuery','params'=>['callback_query_id'=>$query]+($text===''?[]:['text'=>CDCA_TG_Message::clip($text,190),'show_alert'=>$alert])]],'0');}
}
