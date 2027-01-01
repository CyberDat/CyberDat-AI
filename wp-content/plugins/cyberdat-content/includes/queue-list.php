<?php
/**
 * The list of the Content Queue (owner 01.01.2027): four groups in the order the owner needs them. What is settled is one line that opens
 * the whole card. The groups are found anew at every look from the state of the jobs and of their publication; nothing is written here.
 */
defined('ABSPATH') || exit;
final class CDCA_Queue_List {
 public const SIZE=20;
 public const WAITING=1,WORK=2,APPROVED=3,CLOSED=4;
 public const GROUPS=[self::WAITING=>'Ждут решения',self::WORK=>'В работе',self::APPROVED=>'Утверждены, ждут выхода',self::CLOSED=>'Вышли и закрыты'];
 /**
  * 1 waits for the owner, the newest text on top; 2 is in the queue of the PC, being written or stopped, the latest change on top;
  * 3 is approved, the next to come out on top, without a time last; 4 came out, was rejected or is a test, the latest on top.
  * @return array{ids:list<int>,groups:array<int,int>,counts:array<int,int>}
  */
 public static function all(CDCA_Store $s,string $section=''): array {
  $db=$s->db;$table=$s->p.'publications';$has=$db->get_var($db->prepare('SHOW TABLES LIKE %s',$db->esc_like($table)))===$table;
  $where=['cyber'=>"WHERE j.template<>'ai_news'",'ai'=>"WHERE j.template='ai_news'"][$section]??'';
  // The mark of a test reservation stands in the payload as JSON; a quotation mark inside a text is escaped there.
  $release=$has?"COALESCE(p.status,'') AS release_status,COALESCE(p.scheduled_at,0) AS slot,COALESCE(p.published_at,0) AS published,COALESCE(p.payload LIKE '%\"staging_test_only\":true%',0) AS reserved_test":"'' AS release_status,0 AS slot,0 AS published,0 AS reserved_test";
  $rows=$db->get_results("SELECT j.id,j.status,j.is_test,j.created,COALESCE(v.written,0) AS written,COALESCE(e.moved,j.created) AS moved,$release FROM {$s->p}jobs j LEFT JOIN (SELECT job_id,MAX(created) AS written FROM {$s->p}versions GROUP BY job_id) v ON v.job_id=j.id LEFT JOIN (SELECT job_id,MAX(created) AS moved FROM {$s->p}events WHERE old_status<>new_status GROUP BY job_id) e ON e.job_id=j.id".($has?" LEFT JOIN $table p ON p.job_id=j.id":'')." $where",ARRAY_A);
  cdca_need(!$db->last_error,'content_read');$order=[];$groups=[];$counts=array_fill_keys(array_keys(self::GROUPS),0);
  foreach($rows?:[] as $r){
   $id=(int)$r['id'];$out=$r['release_status']==='published';$planned=in_array($r['release_status'],['scheduled','error'],true);
   $group=(int)$r['is_test']||(int)$r['reserved_test']||$out||$r['status']==='rejected'?self::CLOSED:match($r['status']){'approved'=>self::APPROVED,'draft_ready','in_review'=>self::WAITING,default=>self::WORK};
   $key=match($group){self::WAITING=>-(int)$r['written'],self::WORK=>-(int)$r['moved'],self::APPROVED=>$planned?(int)$r['slot']:PHP_INT_MAX,self::CLOSED=>-($out?(int)$r['published']:(int)$r['moved'])};
   $groups[$id]=$group;++$counts[$group];$order[]=[$group,$key,-$id];
  }
  sort($order);return ['ids'=>array_map(static fn($x)=>-$x[2],$order),'groups'=>$groups,'counts'=>$counts];
 }
 /** The page that holds this card; null when the filter does not show it. */
 public static function page(array $list,int $job): ?int {$at=array_search($job,$list['ids'],true);return $at===false?null:intdiv($at,self::SIZE)+1;}
 public static function pages(array $list): int {return max(1,(int)ceil(count($list['ids'])/self::SIZE));}

 /** A day without its year, unless that could be another day. */
 private static function day(int $stamp,int $now): string {return (new DateTimeImmutable('@'.$stamp))->setTimezone(new DateTimeZone(CDCA_Publication_Policy::ZONE))->format(abs($now-$stamp)>300*86400?'d.m.Y в H:i':'d.m в H:i');}
 /**
  * What became of an article, in a few words.
  * @return array{text:string,url:string,wrong:bool}  url: of the article on the site
  */
 public static function state(CDCA_Store $s,array $job): array {
  $id=(int)$job['id'];$say=static fn(string $text,bool $wrong=false,string $url=''): array=>['text'=>$text,'url'=>$url,'wrong'=>$wrong];if((int)$job['is_test']){return $say('Тестовая');}
  $now=$s->now();$p=class_exists('CDCA_Publications',false)?new CDCA_Publications($s):null;$row=$p===null?null:CDCA_One_Button::row($p,$id);
  try{if($row!==null&&!empty($p->payload($row)['staging_test_only'])){return $say('Тестовая бронь, не выходит');}}catch(Throwable $e){CDCA_One_Button::log($id,$e);return $say('Запись о публикации повреждена',true);}
  if($row!==null&&$row['status']==='published'){
   $post=(int)$row['post_id'];$live=$post>0&&get_post_status($post)==='publish';return $say('Вышла '.self::day((int)$row['published_at'],$now).($live?'':', сейчас на сайте её нет'),false,$live?(string)get_permalink($post):'');
  }
  if($job['status']==='rejected'){$why=class_exists('CDCA_C2_JSON',false)?(CDCA_Owner_Edit::REASONS[CDCA_Owner_Edit::kept($s,$id,['owner_reason'])[0]['reason']??'']??''):'';return $say('Отклонена'.($why===''?'':': '.$why));}
  if($job['status']!=='approved'){return $say('');}
  if($row!==null&&$row['status']==='error'){return $say('Не вышла. '.CDCA_One_Button::reason((string)$row['last_error']),true);}
  if($p===null||!CDCA_Publications::enabled()){return $say('Утверждена, публикация выключена');}
  if($row===null||$row['status']!=='scheduled'){return $say('Утверждена, времени выхода нет',true);}
  $when=CDCA_One_Button::when((int)$row['scheduled_at'],$now);return (int)$row['scheduled_at']<$now-180?$say('Должна была выйти '.$when.', но не вышла',true):$say('Выйдет '.$when);
 }

 // ---- the page
 public static function heading(int $group,int $count): string {return '<h2 class="cdca-group">'.esc_html(self::GROUPS[$group].': '.$count).'</h2>';}
 /** The line of a settled article. The card follows, then '</details>'. */
 public static function row(int $id,string $title,array $state,bool $open): string {
  return '<details class="cdca-row" data-row-id="'.$id.'"'.($open?' open':'').'><summary><span class="cdca-row-id">#'.$id.'</span> <span class="cdca-row-title">'.esc_html($title).'</span> <span class="cdca-row-state'.($state['wrong']?' is-wrong':'').'">'.esc_html($state['text']).($state['url']===''?'':' · <a href="'.esc_url($state['url']).'" target="_blank" rel="noopener">Открыть статью</a>').'</span></summary>';
 }
 public static function pager(int $page,int $pages,string $section): string {
  if($pages<2){return '';}
  $step=static fn(string $label,int $to): string=>$to<1||$to>$pages?'<span class="button disabled" aria-disabled="true">'.$label.'</span>':'<a class="button" href="'.esc_url(add_query_arg(array_filter(['page'=>'cyberdat-content','section'=>$section])+['cp'=>$to],admin_url('admin.php'))).'">'.$label.'</a>';
  return '<nav class="cdca-pages" aria-label="Страницы очереди">'.$step('Назад',$page-1).' <span aria-current="page">Страница '.$page.' из '.$pages.'</span> '.$step('Дальше',$page+1).'</nav>';
 }

 // ---- after a decision
 /** The queue with the filter the owner pressed the button under, without what belonged to that one look. A form sends its address without the host. */
 public static function from(): string {
  parse_str((string)parse_url((string)wp_get_referer(),PHP_URL_QUERY),$q);$section=($q['page']??'')==='cyberdat-content'&&in_array($q['section']??'',['cyber','ai'],true)?$q['section']:'';
  return add_query_arg(array_filter(['page'=>'cyberdat-content','section'=>$section]),admin_url('admin.php'));
 }
 /** An approval and a refusal lead to the top of the list, to the next article that waits, and not after the decided one. */
 public static function after(int $job,string $note=''): string {return add_query_arg(['cdca_done'=>$job]+($note===''?[]:['cdca_note'=>$note]),self::from());}
 /** The line above the list. It tells the state of now, whatever the address says. */
 public static function told(CDCA_Store $s): string {
  $id=$_GET['cdca_done']??'';if(!is_string($id)||preg_match('/^[1-9]\d{0,9}$/D',$id)!==1){return '';}
  $job=$s->db->get_row($s->db->prepare("SELECT * FROM {$s->p}jobs WHERE id=%d",(int)$id),ARRAY_A);if(!$job||!in_array($job['status'],['approved','rejected'],true)){return '';}
  $state=self::state($s,$job);$text=mb_strtolower(mb_substr($state['text'],0,1)).mb_substr($state['text'],1);if($job['status']==='approved'&&!str_starts_with($text,'утверждена')){$text='утверждена, '.$text;}
  $note=is_string($_GET['cdca_note']??null)?(CDCA_One_Button::NOTES[$_GET['cdca_note']]??''):'';
  return '<div class="cdca-told" role="status"><p><strong>#'.(int)$id.'</strong> '.esc_html($text).' · <a href="'.esc_url(cdca_admin_job_url((int)$id)).'">Открыть</a></p>'.($note===''?'':'<p>'.esc_html($note).'</p>').'</div>';
 }
}
