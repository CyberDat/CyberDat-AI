<?php
/**
 * The desk between the queue and Telegram. It has no token and no network: what should stand in the chat goes as files into out/, the
 * service beside it sends them and puts presses and answers into in/. A press does what CDCA_One_Button does for the card on the site;
 * there is no second way to approve, release, cancel or refuse. Whatever happens here, the button on the site goes on working.
 *
 * The chat holds what waits for the owner and nothing else (owner 01.01.2027): an article goes as soon as it is decided, all approved
 * ones together are one short message, and what the owner deleted does not come again.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_TG_Desk {
 public const ACTOR='владелец, Telegram';
 /** Without a translation the article comes in English after this long. */
 private const WAIT_S=1800;
 /** Telegram refused a new message: it is tried again this many times, not for ever. */
 private const AGAIN=2;
 private const PRESS='/^p-[0-9]{1,20}\.json$/D',RESULT='/^r-[0-9a-f]{32}\.json$/D',KNOWN='/^k-[0-9a-f]{32}\.json$/D';
 /** Two rows beside those of the articles: the message «Утверждено», and old messages that belong to no article any more. */
 public const BOARD=0,LOOSE=PHP_INT_MAX;
 /** So many approved articles are named in one message, so many old messages go in one file. */
 private const LINES=30,SWEEP=20;
 /** The timer looks once a minute; an article this late did not come out. */
 private const LATE_S=180;
 private CDCA_TG_Store $t;
 public function __construct(private CDCA_Store $s,private string $spool) {$this->t=new CDCA_TG_Store($s);}
 public static function spool(): string {return defined('CDCA_TELEGRAM_SPOOL')?CDCA_TELEGRAM_SPOOL:'/var/lib/cyberdat-c2-telegram';}

 // ---- one round of work
 public function arrived(): bool {foreach(@scandir($this->spool.'/in')?:[] as $f){if(preg_match(self::PRESS,$f)||preg_match(self::RESULT,$f)||preg_match(self::KNOWN,$f)){return true;}}return false;}
 /** The answers of Telegram first, then the presses in their order. Returns the jobs that have to be looked at at once. */
 public function receive(): array {
  $files=@scandir($this->spool.'/in')?:[];natsort($files);$jobs=[];$results=preg_grep(self::RESULT,$files);$presses=preg_grep(self::PRESS,$files);$known=preg_grep(self::KNOWN,$files);
  foreach([...$results,...$presses,...$known] as $f){$path=$this->spool.'/in/'.$f;
   try{$v=!is_link($path)&&is_file($path)&&filesize($path)<=65536?json_decode((string)file_get_contents($path),true,16):null;$job=!is_array($v)?null:(in_array($f,$results,true)?$this->result($v):(in_array($f,$known,true)?$this->loose($v):$this->press($v)));if($job){$jobs[$job]=$job;}}
   catch(Throwable $e){if(self::outage($e)){throw $e;}self::log(0,$e);}
   @unlink($path);
  }
  return array_values($jobs);
 }
 /** A database that is away for a minute must not lose a press: the file stays and is read again. */
 private static function outage(Throwable $e): bool {return in_array($e->getMessage(),['telegram_database','content_database','content_read'],true);}
 private static function log(int $job,Throwable $e): void {error_log('CyberDat Telegram: job='.$job.' code='.(preg_match('/^[A-Za-z_]{3,64}$/D',$e->getMessage())?$e->getMessage():get_class($e)).' line='.basename($e->getFile()).':'.$e->getLine());}
 /** Whatever was decided on the site leaves a line in the history: with it the next round need not be waited for. */
 public function moved(): int {return (int)($this->t->rows("SELECT MAX(id) AS last FROM {$this->s->p}events")[0]['last']??0);}
 /** Every article that has a message, or should get one; then the message of the approved ones. */
 public function round(): void {
  update_option(CDCA_TG_Store::ALIVE,(int)@filemtime($this->spool.'/alive'),false);$p=$this->s->p;$db=$this->s->db;$out=$db->get_var($db->prepare('SHOW TABLES LIKE %s',$db->esc_like($p.'publications')))===$p.'publications';
  $ids=$this->t->rows("SELECT j.id FROM {$p}jobs j LEFT JOIN {$p}tg_messages m ON m.job_id=j.id".($out?" LEFT JOIN {$p}publications p ON p.job_id=j.id":'')." WHERE j.is_test=0 AND ((m.job_id IS NULL AND (j.status IN ('draft_ready','in_review')".($out?" OR (j.status='approved' AND (p.status='error' OR (p.status='scheduled' AND p.scheduled_at<".($this->s->now()-self::LATE_S).")))":'').")) OR (m.job_id IS NOT NULL AND (m.closed<>j.revision OR m.body NOT LIKE '%\"parts\":[]%'))) ORDER BY j.id LIMIT 200");
  foreach($ids as $r){$this->tell((int)$r['id']);}$this->board();
 }
 /** One article that cannot be told must not keep the others back. */
 public function tell(int $job): void {
  try{$this->sync($job);}catch(Throwable $e){if(self::outage($e)){throw $e;}self::log($job,$e);}
 }

 // ---- what should stand in the chat
 public function sync(int $job): void {
  if(in_array($job,CDCA_TG_Store::HELD,true)){return;}$j=$this->s->read($job);$v=$this->t->version($job);$m=$this->known($job);$now=$this->s->now();
  if(!$v||(int)$j['is_test']){return;}$written=$this->t->written($job,(int)$v['version']);$open=CDCA_TG_Store::draft($j);
  if($m!==null&&$m['body']['pending']!==null){$this->lost($m,$now);return;}
  $stand=$open||$this->failed($j,$now);
  if($m===null||($open&&$m['version']!==$written)){
   if(!$stand||!$this->t->covers($j,$v)){if($m===null){return;}$stand=false;}
   else{$m=['version'=>$written,'body'=>['trash'=>$m===null?[]:[...$m['body']['trash'],...self::waste($m['body']['parts'])]]+self::blank()['body']]+self::blank($job,$now);$this->t->save($m);}
  }
  $body=&$m['body'];$parts=null;$closed=0;
  if($stand&&!$body['mute']){$parts=$this->view($j,$v,$m,(bool)$body['parts'],$now);if($parts!==null){$body['name']=$this->name($j,$v);}}
  else{
   if($body['parts']){$body['trash']=[...$body['trash'],...self::waste($body['parts'])];$body['parts']=[];}
   // Decided: what was deleted by hand before counts no more. Should the article come back, it comes at once and whole.
   if(!$stand){$body['mute']=$body['ask']=false;$body['note']='';$body['back']=true;if($j['status']==='rejected'||$this->out($job)){$closed=(int)$j['revision'];}}
  }
  // After «Отменить» the owner is looking at the chat; an article that did not come out makes itself heard.
  if(!$this->send($m,$parts,$body['parts']||$body['trash']||$parts===null?'1':'2',$open&&$body['back'])){$m['closed']=$closed;$this->t->save($m);}
 }
 private function release(int $job): ?array {return CDCA_One_Button::row(new CDCA_Publications($this->s),$job);}
 private function out(int $job): bool {return ($this->release($job)['status']??'')==='published';}
 /** An approved article the timer could not release, or did not. */
 private function failed(array $j,int $now): bool {
  if($j['status']!=='approved'){return false;}$row=$this->release((int)$j['id']);if($row===null||!in_array($row['status'],['scheduled','error'],true)){return false;}
  try{if(!empty((new CDCA_Publications($this->s))->payload($row)['staging_test_only'])){return false;}}catch(Throwable $e){return true;}
  return $row['status']==='error'||(CDCA_Publications::enabled()&&(int)$row['scheduled_at']<$now-self::LATE_S);
 }

 // ---- «Утверждено»: one message for everything that waits for its time
 /** @return array<int,array{slot:int,line:string,job:array,version:array}> in the order they come out, those without a time last */
 private function approved(int $now): array {
  $out=[];$on=CDCA_Publications::enabled();
  foreach($this->t->rows("SELECT * FROM {$this->s->p}jobs WHERE status='approved' AND is_test=0") as $j){
   $id=(int)$j['id'];
   try{
    $v=$this->t->version($id);if(!$this->t->covers($j,$v)||$this->failed($j,$now)){continue;}$row=$this->release($id);if($row!==null&&($row['status']==='published'||!empty((new CDCA_Publications($this->s))->payload($row)['staging_test_only']))){continue;}
    $slot=$row!==null&&$row['status']==='scheduled'?(int)$row['scheduled_at']:0;
    $out[$id]=['slot'=>$slot,'line'=>($slot?str_replace(' в ',' ',CDCA_One_Button::when($slot,$now)):($on?'времени нет, сама не выйдет':'без времени')).' · #'.$id.' '.CDCA_TG_Message::plain($this->name($j,$v)),'job'=>$j,'version'=>$v];
   }catch(Throwable $e){if(self::outage($e)){throw $e;}self::log($id,$e);}
  }
  uksort($out,static fn($a,$b)=>[$out[$a]['slot']?:PHP_INT_MAX,$a]<=>[$out[$b]['slot']?:PHP_INT_MAX,$b]);return $out;
 }
 /** A new approval brings the message to the end of the chat, without a sound. A line that goes, goes where the message stands. */
 public function board(): void {try{$this->approvals();$this->sweep();}catch(Throwable $e){if(self::outage($e)){throw $e;}self::log(0,$e);}}
 private function approvals(): void {
  $now=$this->s->now();$m=$this->known(self::BOARD)??self::blank(self::BOARD,$now);if($m['body']['pending']!==null){$this->lost($m,$now);return;}
  $rows=$this->approved($now);$ids=array_keys($rows);$body=&$m['body'];$fresh=(bool)array_diff($ids,$body['rows']);
  if(($fresh||!$rows)&&$body['parts']){$body['trash']=[...$body['trash'],...self::waste($body['parts'])];$body['parts']=[];}
  $same=$ids===$body['rows'];$body['rows']=$ids;$parts=null;
  // Without a new approval a message that is not there was deleted by the owner, and stays away.
  if($rows&&($fresh||$body['parts'])){
   $lines=array_column(array_slice($rows,0,self::LINES),'line');if(count($rows)>self::LINES){$lines[]='Ещё '.(count($rows)-self::LINES).', они на сайте.';}if(!CDCA_Publications::enabled()){$lines[]='';$lines[]='Публикация выключена: сами статьи не выйдут.';}
   $keys=[];foreach(array_slice($rows,0,self::LINES,true) as $id=>$r){
    $b=['job_id'=>$id,'version'=>$r['version']['version'],'document_hash'=>$r['version']['document_hash'],'signature'=>'','revision'=>$r['job']['revision'],'slot'=>0];
    if(!$r['slot']&&CDCA_Publications::enabled()){$keys[]=['text'=>'⚡ Сейчас #'.$id,'callback_data'=>$this->t->token(['action'=>'release']+$b)];}$keys[]=['text'=>'Отменить #'.$id,'callback_data'=>$this->t->token(['action'=>'cancel']+$b)];
   }
   $text=implode("\n",$lines);$parts=[['kind'=>'text','html'=>"<b>Утверждено</b>\n".CDCA_TG_Message::html($text),'plain'=>"Утверждено\n".$text,'photo'=>'','keys'=>array_chunk($keys,2)]];
  }
  if(!$this->send($m,$parts,'1',true)&&!$same){$this->t->save($m);}
 }
 /** Old messages of this service that belong to nothing: a few at a time, behind everything else. */
 private function sweep(): void {
  $m=$this->known(self::LOOSE);if($m===null||!$m['body']['trash']&&$m['body']['pending']===null){return;}if($m['body']['pending']!==null){$this->lost($m,$this->s->now());return;}$this->send($m,null,'3',true);
 }
 /** The service tells once which messages it ever sent. Those no article knows any more are from older versions. */
 private function loose(array $v): ?int {
  $ids=array_filter(is_array($v['messages']??null)?$v['messages']:[],static fn($i)=>is_int($i)&&$i>0);if(!$ids){return null;}$mine=[];
  foreach($this->t->rows("SELECT job_id FROM {$this->s->p}tg_messages") as $r){$b=$this->known((int)$r['job_id'])['body'];$mine=[...$mine,...array_column($b['parts'],'id'),...array_column($b['trash'],'id'),...$b['short']];}
  $m=$this->known(self::LOOSE)??self::blank(self::LOOSE,$this->s->now());foreach(array_diff(array_unique($ids),$mine) as $id){$m['body']['trash'][]=['id'=>$id,'kind'=>'','old'=>false];}$this->t->save($m);return null;
 }
 /** What a message is called when one line has to say it. */
 private function name(array $j,array $v): string {
  $doc=json_decode($v['document'],true);$name='';try{$name=CDCA_Cover_Policy::title(cdca_cover_service($this->s)->current((int)$j['id'],(int)$v['version'],$v['document_hash'])['facts']);}catch(Throwable $e){if(self::outage($e)){throw $e;}}
  foreach([$this->t->message((int)$j['id'])['body']['name']??'',$doc['cover_product']??'',$doc['headline']??''] as $t){if(!is_string($name)||trim($name)===''){$name=$t;}}return CDCA_TG_Message::clip(trim((string)$name),60);
 }

 /** @return list<array>|null  null: nothing to change, or nothing to send yet */
 private function view(array $j,array $v,array $m,bool $sent,int $now): ?array {
  if(!$this->t->covers($j,$v)){return null;}
  $source=['refused'=>'','rows'=>[]];if(CDCA_TG_Store::draft($j)){$source=cdca_admin_source($this->s,$j)['look'];}
  $look=CDCA_One_Button::look($this->s,$j,$v,$source['refused']);if($look['kind']==='test'){return null;}
  $article=$this->t->article($v);cdca_need($article!==null,'telegram_article');$ru=$this->t->russian($v,$article);$late=$m['body']['back']||$now-$m['seen']>=self::WAIT_S;
  if(!$sent&&CDCA_TG_Store::draft($j)){
   if($look['cover']['state']===null&&!$late){return null;}
   // The drafts from before the switch come with their translation only: ten a night, not all at once in English.
   if($ru===null&&(!$late||!$m['body']['back']&&(int)$v['created']<(int)get_option(CDCA_TG_Store::SINCE,0))){return null;}
  }
  $notes=[];$text=$ru??$this->t->english($v,$article);
  if($ru===null){$notes[]='Перевода нет, статья по-английски.';}elseif($ru['english']>0){$notes[]='Часть текста осталась по-английски: её перевод не сошёлся с оригиналом.';}
  if($text['places']){$notes[]='Исправлено мест: '.$text['places'].'.';}
  $draft=$look['kind']==='draft';$signature=$look['cover']['state']['signature']??'';[$strip,$picks]=$draft?$this->backgrounds($j,$v):['',[]];[$end,$keys]=$this->state($j,$v,$m,$look,$source['refused'],$now);
  return CDCA_TG_Message::compose(['blocks'=>$text['blocks'],'photo'=>$signature!==''?$signature.$strip:($sent?self::photo($m):''),'notes'=>$notes,'marks'=>$draft?CDCA_TG_Message::marks($article['doc'],$article['snapshot']):[],'source'=>$draft?CDCA_TG_Message::source($source['rows']):[],'end'=>$end,'keys'=>$keys,'picks'=>$picks]);
 }
 // ---- the backgrounds of the cover
 /** The pictures the owner can choose from, in the order of the card: [variants, place of the chosen one]. */
 private function variants(int $job,array $v): array {
  $images=cdca_images_service($this->s);$version=(int)$v['version'];$all=$images->variants($job,$version,$v['document_hash']);if(!$all){return [[],null];}$chosen=null;
  try{$chosen=$images->selected($job,$version,$v['document_hash'],true)['selection'];}catch(CDCA_C2_Error $e){if($e->getMessage()!=='ILLUSTRATION_REQUIRED'){throw $e;}}
  // More than fit into one row: those drawn together with the chosen one.
  if(count($all)>CDCA_TG_Picture::THUMBS&&$chosen){$all=array_values(array_filter($all,static fn($x)=>$x['batch_id']===$chosen['batch_id']));}$all=array_slice($all,0,CDCA_TG_Picture::THUMBS);
  $at=null;foreach($all as $i=>$x){if($chosen&&$x['batch_id']===$chosen['batch_id']&&$x['variant_id']===$chosen['variant_id']){$at=$i;}}return [$all,$at];
 }
 private static function pick(array $x): string {return substr(hash('sha256',$x['batch_id'].'|'.$x['variant_id']),0,16);}
 /** What the picture shows below the cover, as a part of its name, and the row «1 ✓» «2» «3» «4». One background: neither. */
 private function backgrounds(array $j,array $v): array {
  [$all,$at]=$this->variants((int)$j['id'],$v);if(count($all)<2||$at===null){return ['',[]];}$b=['job_id'=>$j['id'],'version'=>$v['version'],'document_hash'=>$v['document_hash'],'signature'=>'','revision'=>$j['revision'],'action'=>'cover'];$row=[];
  foreach($all as $i=>$x){$row[]=['text'=>($i+1).($i===$at?' ✓':''),'callback_data'=>$this->t->token(['slot'=>$i+1,'reason'=>self::pick($x)]+$b)];}
  return ['/'.substr(hash('sha256',$at.':'.implode(',',array_map(self::pick(...),$all))),0,16),[$row]];
 }
 /** Another background: what a press on its picture on the site does. Refused, the cover stays as it was. */
 private function background(array $j,array $v,array $b): string {
  cdca_need(CDCA_TG_Store::draft($j),'one_stale');$job=(int)$j['id'];$n=(int)$b['slot'];[$all,$at]=$this->variants($job,$v);$x=$all[$n-1]??null;cdca_need($x!==null&&hash_equals(self::pick($x),$b['reason']),'one_stale');if($at===$n-1){return 'Фон '.$n.' уже стоит на обложке.';}
  $undo=[cdca_images_service($this->s)->undo($job),cdca_cover_service($this->s)->undo($job)];
  try{cdca_images_take($this->s,$job,(int)$v['version'],$v['document_hash'],$x['batch_id'],$x['variant_id']);}
  catch(Throwable $e){foreach($undo as $back){try{$back();}catch(Throwable $lost){error_log('CyberDat Telegram: the picture state of job '.$job.' was not put back');}}throw $e;}
  return 'На обложке фон '.$n.'.';
 }
 /** The end of the last message and its buttons. The words are those of the card on the site. */
 private function state(array $j,array $v,array $m,array $look,string $refused,int $now): array {
  $slot=(int)$look['slot'];$when=$slot?CDCA_One_Button::when($slot,$now):'';$b=['job_id'=>$j['id'],'version'=>$v['version'],'document_hash'=>$v['document_hash'],'signature'=>$look['cover']['state']['signature']??'','revision'=>$j['revision'],'slot'=>0];
  $key=fn(string $text,string $action,int $time=0,string $reason='')=>['text'=>$text,'callback_data'=>$this->t->token(['action'=>$action,'slot'=>$time,'reason'=>$reason]+$b)];
  $fix=['text'=>'✏️ Исправить','url'=>self::card((int)$j['id'])];$note=$m['body']['note']===''?[]:[$m['body']['note']];$name=($j['template']==='ai_news'?'AI News':'Cybersecurity').' · #'.$j['id'];
  switch($look['kind']){
   case 'broken':return [['Запись о публикации повреждена. Напишите администратору.'],[[$fix]]];
 case 'set':return [['Статья не вышла. '.$name,'Должна была выйти '.$when.', но не вышла: таймер публикации не работает.',...$note],[[$key('Отменить','cancel'),$fix]]];
   case 'error':return [['Статья не вышла. '.$name,$look['why'],...$note],[[$key('Отменить','cancel'),$fix]]];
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
 /** A row as this version keeps it. What a version before it left to be edited or deleted becomes what has to go. */
 private function known(int $job): ?array {
  $m=$this->t->message($job);if($m===null){return null;}$b=$m['body']+self::blank()['body'];
  foreach([...(array)($b['stale']??[]),...(($b['old']??null)?[$b['old']]:[])] as $id){$b['trash'][]=['id'=>(int)$id,'kind'=>'','old'=>false];}unset($b['stale'],$b['old']);return ['body'=>$b]+$m;
 }
 private static function blank(int $job=0,int $now=0): array {return ['job_id'=>$job,'version'=>0,'seen'=>$now,'closed'=>0,'body'=>['parts'=>[],'pending'=>null,'ask'=>false,'note'=>'','again'=>0,'trash'=>[],'short'=>[],'mute'=>false,'back'=>false,'rows'=>[],'name'=>'']];}
 /** Messages that have to go, the last one first: it has the buttons. */
 private static function waste(array $parts): array {return array_map(static fn($p)=>['id'=>(int)$p['id'],'kind'=>$p['kind'],'old'=>false],array_reverse(array_values(array_filter($parts,static fn($p)=>(int)$p['id']>0))));}

 // ---- from what stands there to what should
 /** One file with everything between the two. False: there is nothing to do. */
 private function send(array $m,?array $parts,string $order,bool $quiet): bool {
  $calls=$this->calls($m,$parts,$quiet);if(!$calls){return false;}$before=$m;$id=bin2hex(random_bytes(16));
  $m['body']['pending']=['id'=>$id,'at'=>$this->s->now(),'calls'=>array_column($calls,'mark')];$m['closed']=0;$this->t->save($m);
  try{$this->put($id,array_map(static fn($c)=>array_diff_key($c,['mark'=>1]),$calls),$order);}catch(Throwable $e){$this->t->save($before);throw $e;}return true;
 }
 private static function sum(array $p): string {return cdca_hash([$p['kind'],$p['html'],$p['photo'],$p['keys']]);}
 private function calls(array &$m,?array $parts,bool $quiet): array {
  $body=&$m['body'];$out=[];
  // A text cannot become a picture: when the cover came late, everything is sent anew and the old messages go.
  if($parts&&$body['parts']&&$body['parts'][0]['kind']!==$parts[0]['kind']){$body['trash']=[...$body['trash'],...self::waste($body['parts'])];$body['parts']=[];}
  // First what has to go: one article, one cover in the chat.
  foreach(array_slice($body['trash'],0,$m['job_id']===self::LOOSE?self::SWEEP:null) as $x){$out[]=['mark'=>['trash'=>$x['id']]]+$this->away($x,$m['job_id']);}
  if($parts===null){return $out;}$have=$body['parts'];
  foreach($parts as $i=>$p){
   $sum=self::sum($p);$old=$have[$i]??null;if($old&&$old['sum']===$sum){continue;}
   $mark=['part'=>$i,'sum'=>$sum,'kind'=>$p['kind'],'photo'=>$p['photo'],'count'=>count($parts),'fresh'=>$old===null];$message=$old?['message_id'=>(int)$old['id']]:[];
   if($p['kind']==='text'){$out[]=['mark'=>$mark,'method'=>$old?'editMessageText':'sendMessage','params'=>$message+self::text($p['html'],$p['plain'],$p['keys']),'plain'=>$p['plain'],'quiet'=>$quiet||$i>0];continue;}
   $caption=['caption'=>$p['html'],'parse_mode'=>'HTML'];$keys=['reply_markup'=>['inline_keyboard'=>$p['keys']]];
   if(!$old){$out[]=['mark'=>$mark,'method'=>'sendPhoto','params'=>$caption+$keys,'plain'=>$p['plain'],'photo'=>$p['photo'],'job'=>$m['job_id'],'quiet'=>$quiet];}
   elseif($old['photo']!==$p['photo']){$out[]=['mark'=>$mark,'method'=>'editMessageMedia','params'=>$message+['media'=>['type'=>'photo']+$caption]+$keys,'plain'=>$p['plain'],'photo'=>$p['photo'],'job'=>$m['job_id']];}
   else{$out[]=['mark'=>$mark,'method'=>'editMessageCaption','params'=>$message+$caption+$keys,'plain'=>$p['plain']];}
  }
  if(count($have)>count($parts)){foreach(self::waste(array_slice($have,count($parts))) as $x){$body['trash'][]=$x;$out[]=['mark'=>['trash'=>$x['id']]]+$this->away($x,$m['job_id']);}$body['parts']=array_slice($have,0,count($parts));}
  return $out;
 }
 /** Telegram lets a bot delete a message for 48 hours. One it did not delete becomes one line without buttons, its picture a thin strip. */
 private function away(array $x,int $job): array {
  if(!$x['old']){return ['method'=>'deleteMessage','params'=>['message_id'=>$x['id']]];}
  $line='Старое сообщение';if($job>0&&$job<self::LOOSE){$v=$this->t->version($job);$line.=': #'.$job.' '.CDCA_TG_Message::plain($this->name($this->s->read($job),$v));}$html=CDCA_TG_Message::html($line);
  if($x['kind']!=='photo'){return ['method'=>'editMessageText','params'=>['message_id'=>$x['id']]+self::text($html,$line,[]),'plain'=>$line];}
  return ['method'=>'editMessageMedia','params'=>['message_id'=>$x['id'],'media'=>['type'=>'photo','caption'=>$html,'parse_mode'=>'HTML'],'reply_markup'=>['inline_keyboard'=>[]]],'plain'=>$line,'photo'=>'','job'=>$job];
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
 /** The cover as Telegram takes it for sure: the site keeps WebP. Under it the backgrounds to choose from, when its name says so. */
 private function picture(int $job,string $photo,string $path): void {
  if($photo===''){self::write($path,CDCA_TG_Picture::strip());return;}[$signature]=explode('/',$photo);$v=$this->t->version($job);$version=(int)$v['version'];$service=cdca_cover_service($this->s);$c=$service->current($job,$version,$v['document_hash']);cdca_need(hash_equals($c['signature'],$signature),'telegram_cover');
  $thumbs=[];$at=0;if($photo!==$signature){[$all,$at]=$this->variants($job,$v);$images=cdca_images_service($this->s);foreach($all as $x){$thumbs[]=$images->editorFile($job,$version,$v['document_hash'],$x['batch_id'],$x['variant_id'],'hero')['path'];}}
  self::write($path,CDCA_TG_Picture::cover($service->file($c,'hero')['path'],$thumbs,(int)$at));
 }
 /** The answers of Telegram to one file of ours. */
 private function result(array $v): ?int {
  $id=$v['id']??null;if(!is_string($id)||!preg_match('/^[0-9a-f]{32}$/D',$id)||!is_array($v['results']??null)){return null;}
  $r=$this->t->rows("SELECT job_id FROM {$this->s->p}tg_messages WHERE body LIKE %s",'%"id":"'.$id.'"%')[0]??null;if(!$r){return null;}$m=$this->known((int)$r['job_id']);$body=&$m['body'];
  if(($body['pending']['id']??'')!==$id){return null;}$refused=false;$deleted=false;$fresh=[];
  foreach($body['pending']['calls'] as $i=>$c){
   $a=$v['results'][$i]??null;$ok=($a['ok']??false)===true;$gone=($a['gone']??false)===true;
   if(isset($c['trash'])){/* one line already, with its name: the list of old messages must not take it again */if($ok&&array_filter($body['trash'],static fn($x)=>(int)$x['id']===(int)$c['trash']&&$x['old'])){$body['short'][]=(int)$c['trash'];}$body['trash']=self::gone($body['trash'],(int)$c['trash'],$ok||$gone);continue;}
   if(($c['part']??-1)<0){continue;}/* asked for by the version before */$old=$body['parts'][$c['part']]??null;
   if($ok){$fresh[$c['part']]=['id'=>(int)($a['message_id']??$old['id']??0),'sum'=>$c['sum'],'kind'=>$c['kind'],'photo'=>$c['photo']];continue;}
   // It stood there, and somebody deleted it: the owner, nobody else is in this chat.
   if($gone&&!$c['fresh']){$deleted=true;unset($body['parts'][$c['part']]);continue;}
   error_log('CyberDat Telegram: job='.$m['job_id'].' Telegram refused a message, code '.(int)($a['code']??0));
   // Refused twice, with and without its form: not asked again until the text changes.
   if(!$c['fresh']&&$old){$fresh[$c['part']]=['sum'=>$c['sum']]+$old;}else{$refused=true;}
  }
  foreach($fresh as $i=>$p){$body['parts'][$i]=$p;}ksort($body['parts']);$body['parts']=array_values($body['parts']);$body['pending']=null;
  if($deleted||$refused){$body['trash']=[...$body['trash'],...self::waste($body['parts'])];$body['parts']=[];}elseif($fresh){$body['again']=$m['job_id']===self::BOARD?0:$body['again'];$body['back']=false;}
  $body['mute']=$body['mute']||$deleted;
  if($refused&&!$deleted){if(++$body['again']<=self::AGAIN){$body['rows']=[];}elseif($m['job_id']!==self::BOARD){$m['closed']=(int)$this->s->read($m['job_id'])['revision'];}}
  $this->t->save($m);return $m['closed']||in_array($m['job_id'],[self::BOARD,self::LOOSE],true)?null:$m['job_id'];
 }
 /** The list of what has to go after one answer: deleted or not there is done; not deletable is shortened, as a text or as a picture. */
 private static function gone(array $trash,int $id,bool $done): array {
  $out=[];foreach($trash as $x){if((int)$x['id']===$id){if($done||$x['old']&&$x['kind']!==''){continue;}$x=$x['old']?['kind'=>'photo']+$x:['old'=>true]+$x;}$out[]=$x;}return $out;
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
  $job=(int)$b['job_id'];$m=$this->known($job);$latest=$this->t->version($job);
  // An article approved on the site before it was told here: its line has a button, and «Отменить» brings it into the chat.
  if($m===null&&$latest&&in_array($b['action'],['cancel','release'],true)){$m=self::blank($job,$this->s->now());$m['version']=$this->t->written($job,(int)$latest['version']);$m['body']['back']=true;}
  if(in_array($job,CDCA_TG_Store::HELD,true)||$m===null||!$latest||(int)$latest['version']!==(int)$b['version']||!hash_equals($latest['document_hash'],$b['document_hash'])){$this->answer($query,CDCA_One_Button::NOTES['stale'],true);return $job;}
  $say='';$note='';$wrong=false;
  try{
   CDCA_Store::$through=self::ACTOR;$j=$this->s->read($job);$revision=(int)$b['revision'];
   if(in_array($b['action'],['ask','back'],true)){cdca_need(CDCA_TG_Store::draft($j)&&(int)$j['revision']===$revision,'one_stale');$m['body']['ask']=$b['action']==='ask';}
   elseif($b['action']==='cover'){$say=$this->background($j,$latest,$b);}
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
