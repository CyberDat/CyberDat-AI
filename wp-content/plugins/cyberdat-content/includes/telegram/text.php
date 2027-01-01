<?php
/**
 * The article as pieces of plain text, for the translation and for Telegram. They are taken from the page the reader gets, not from the
 * document: whatever the page shows is in the message, and a new section of the page needs no change here. Fixed labels of the page have
 * their Russian words below; every other text is translated by the PC.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_TG_Text {
 private const LABELS=[
  'In 30 seconds'=>'Коротко','What it is'=>'Что это такое','What happened'=>'Что случилось','How the attack works'=>'Как идёт атака','What the attacker gets'=>'Что получает атакующий','What this means'=>'Что это значит','Who is affected'=>'Кого это касается','What to do'=>'Что делать','What to do now'=>'Что делать',
  "What we don't know"=>'Чего мы не знаем','What we don’t know yet'=>'Чего мы пока не знаем','Sources'=>'Источники','Key facts'=>'Главное в цифрах и фактах','Why it matters'=>'Почему это важно','How to check'=>'Как проверить','What is new'=>'Что нового','The numbers'=>'Цифры','How to try it'=>'Как попробовать','How it works'=>'Как это работает',
  'What changes on your bill'=>'Что изменится в счёте','Dates that matter'=>'Важные даты','Who must act'=>'Кому нужно действовать','Specs'=>'Характеристики','Who it is for'=>'Для кого это','About the product'=>'О продукте','Component'=>'Компонент','Vulnerable'=>'Уязвимы','Fixed'=>'Исправлено','No fix named'=>'исправление не названо',
  'CVE'=>'CVE','Status'=>'Статус','Product'=>'Продукт','Impact'=>'Последствия','Fixed in'=>'Исправлено в','Weakness'=>'Тип ошибки','Related CVE'=>'Другие CVE','Investigation by'=>'Кто расследовал','Published'=>'Опубликовано','Exploited in the wild · CISA KEV'=>'Уже используют в атаках · CISA KEV','See the table'=>'См. таблицу',
  'Model'=>'Модель','Maker'=>'Кто сделал','Size'=>'Размер','Context'=>'Контекст','Price'=>'Цена','License'=>'Лицензия','Available on'=>'Где доступна','Released'=>'Дата выхода','Runs locally'=>'Запуск на своём ПК','What changed'=>'Что изменилось','Works with'=>'Работает с','Availability'=>'Доступность','Old price'=>'Старая цена','New price'=>'Новая цена','Effective date'=>'Действует с',
  'Authors/Lab'=>'Авторы','Venue'=>'Где опубликовано','Code released'=>'Код открыт','Main result'=>'Главный результат','Law'=>'Закон','Project'=>'Проект','Standard'=>'Стандарт','Statement'=>'Заявление','Body'=>'Кто выпустил','Next deadline'=>'Ближайший срок','Form factor'=>'Форм-фактор','Key spec'=>'Главная характеристика',
 ];
 private const SKIP=['cdca-article-meta','cdca-article-review','cdca-article-hero','cdca-article-step-label','cdca-article-checkbox','cdca-article-marks'];

 /**
  * @return list<array{id:string,kind:string,parts:list<string>}> in reading order. kind: title, dek, head, sub, text, note, item, step (title,
  * text), row (cells), columns, fact (label, value), code, source (title, address, note)
  */
 public static function blocks(array $doc,array $snapshot): array {
  $html=cdca_article_render($doc,$snapshot,['id'=>'telegram','reviewed'=>true]);cdca_need($html!=='','telegram_document');$page=new DOMDocument();
  $old=libxml_use_internal_errors(true);try{$ok=$page->loadHTML('<?xml encoding="UTF-8"><html><body>'.$html.'</body></html>',LIBXML_NONET);}finally{libxml_clear_errors();libxml_use_internal_errors($old);}cdca_need($ok,'telegram_document');
  $out=[];$add=static function(string $kind,string ...$parts)use(&$out): void {$parts=array_map(static fn($t)=>trim((string)preg_replace('/\s+/u',' ',$t)),$parts);if(implode('',$parts)!==''){$out[]=['id'=>'b'.(count($out)+1),'kind'=>$kind,'parts'=>$parts];}};
  $walk=static function(DOMNode $n,string $in)use(&$walk,&$out,$add): void {
   foreach($n->childNodes as $c){
    if(!$c instanceof DOMElement){continue;}$class=' '.$c->getAttribute('class').' ';foreach(self::SKIP as $s){if(str_contains($class,' '.$s.' ')){continue 2;}}$t=$c->textContent;
    switch($c->tagName){
     case 'figure':break;
     case 'h1':$add('title',$t);break;
     case 'h2':$add('head',$t);break;
     case 'h3':$add('sub',$t);break;
     case 'caption':$add('note',$t);break;
     case 'p':$add(str_contains($class,' cdca-article-dek ')?'dek':(str_contains($class,' cdca-article-note ')?'note':'text'),$t);break;
     case 'pre':$t=trim($t);if($t!==''){$out[]=['id'=>'b'.(count($out)+1),'kind'=>'code','parts'=>[$t]];}break;
     case 'tr':$cells=[];foreach($c->childNodes as $x){if($x instanceof DOMElement){$cells[]=$x->textContent;}}$add($c->getElementsByTagName('th')->length&&!$c->getElementsByTagName('td')->length?'columns':'row',...$cells);break;
     case 'dl':foreach($c->getElementsByTagName('dt') as $dt){$dd=$dt->nextSibling;while($dd&&!$dd instanceof DOMElement){$dd=$dd->nextSibling;}$add('fact',$dt->textContent,$dd?$dd->textContent:'');}break;
     case 'li':
      if($in==='sources'){$a=$c->getElementsByTagName('a')->item(0);$note=$c->getElementsByTagName('span')->item(0);$note=$note?$note->textContent:'';$add('source',$a?$a->textContent:($note===''?$t:mb_substr($t,0,max(0,mb_strlen($t)-mb_strlen($note)))),$a?$a->getAttribute('href'):'',preg_replace('/^\s*—\s*/u','',$note));break;}
      if($c->getElementsByTagName('h3')->length){$body=$c->getElementsByTagName('p')->item(0);$add('step',$c->getElementsByTagName('h3')->item(0)->textContent,$body?$body->textContent:'');break;}
      $add('item',$t);break;
     default:$walk($c,str_contains($class,' cdca-article-sources ')?'sources':$in);
    }
   }
  };
  $walk($page->getElementsByTagName('body')->item(0),'');return $out;
 }
 public static function label(string $text): ?string {$t=trim($text);if(isset(self::LABELS[$t])){return self::LABELS[$t];}
  foreach(['/^About (.+)$/u'=>'О продукте $1','/^Source: (.+)$/u'=>'Источник: $1','/^(\d\S*) through (\d\S*)$/u'=>'от $1 до $2 включительно','/^before (\d\S*)$/u'=>'раньше $1','/^(\d\S*) and (?:earlier|older)$/u'=>'$1 и раньше','/^(\d\S*) and (?:later|newer)$/u'=>'$1 и новее','/^(\d\S*) and later (\d\S*) releases$/u'=>'$1 и новее в ветке $2',
   '/^see the advisory of (.+)$/u'=>'см. бюллетень $1','/^see (KB\d+) of (.+)$/u'=>'см. $1 у $2','/^No fix named, see the advisory of (.+)$/u'=>'исправление не названо, см. бюллетень $1','/^No fix named, see (KB\d+) of (.+)$/u'=>'исправление не названо, см. $1 у $2',
   '/^Sources disagree: (\S+) is named as affected and as fixed$/u'=>'источники спорят: $1 названа и уязвимой, и исправленной','/^Async patch to (.+)$/u'=>'отдельный патч (Async patch) к $1'] as $form=>$to){if(preg_match($form,$t)===1){return preg_replace($form,$to,$t);}}
  return null;
 }
 /** Only words need a translation: not a name, a version, a CVE, a command, an address, nor a label of the page. */
 private static function words(array $block,int $part,array $names): bool {
  $text=$block['parts'][$part];if(in_array($block['kind'],['code','source','columns'],true)||self::label($text)!==null||in_array($text,$names,true)){return false;}
  if($block['kind']==='fact'&&$part===1&&in_array($block['parts'][0],['Product','Model','Maker','Investigation by'],true)){return false;}
  return preg_match('/\p{Ll}{2,}/u',(string)preg_replace('~https?://\S+|\b[A-Za-z]*\d[\w.\-]*|`[^`]*`~u',' ',$text))===1;
 }
 /** What the PC translates: [['id'=>'b3.0','kind'=>'text','text'=>...]] */
 public static function texts(array $blocks,array $names): array {$out=[];foreach($blocks as $b){foreach($b['parts'] as $i=>$t){if(self::words($b,$i,$names)){$out[]=['id'=>$b['id'].'.'.$i,'kind'=>$b['kind'],'text'=>$t];}}}return $out;}
 /** Names a translation has to leave as they are; the PC finds more by their form. */
 public static function names(array $doc,array $snapshot): array {
  $s=$snapshot['story_support']??[];$out=[$s['product']??'',$snapshot['scope']['target']['vendor']??'',$doc['cover_company']??'',$doc['cover_product']??''];
  foreach($snapshot['sources']??[] as $x){$p=$x['publisher']??'';$out[]=is_array($p)?($p['name']??''):$p;}foreach($doc['extra_rows']??[] as $r){$out[]=$r['component']??'';}
  return array_slice(array_values(array_unique(array_filter(array_map(static fn($t)=>is_string($t)?trim($t):'',$out),static fn($t)=>$t!==''&&mb_strlen($t)<=80))),0,40);
 }
 /** The same blocks in Russian. $ru: id => text; a text without a translation stays English. */
 public static function russian(array $blocks,array $ru): array {
  foreach($blocks as &$b){foreach($b['parts'] as $i=>$t){$b['parts'][$i]=$ru[$b['id'].'.'.$i]??(in_array($b['kind'],['code','source'],true)?$t:(self::label($t)??$t));}}unset($b);return $blocks;
 }
 /** Stands before every place the owner corrected on the site; the column of a table is called «исправлено», too, hence the pencil. */
 public const FIXED='✏️ исправлено · ';
 /**
  * The article after a correction on the site: what stayed as it was keeps its Russian words, a corrected place has its new English ones.
  * $was: the blocks before it; $ru: the same blocks in Russian; $now: the blocks of today.
  * @return array{0:list<array>,1:int} the blocks, and how many places were corrected
  */
 public static function corrected(array $was,array $ru,array $now): array {
  $n=count($was);$m=count($now);$same=static fn(int $i,int $k): bool=>$was[$i]['kind']===$now[$k]['kind']&&$was[$i]['parts']===$now[$k]['parts'];$best=array_fill(0,$n+1,array_fill(0,$m+1,0));
  for($i=$n-1;$i>=0;$i--){for($k=$m-1;$k>=0;$k--){$best[$i][$k]=$same($i,$k)?$best[$i+1][$k+1]+1:max($best[$i+1][$k],$best[$i][$k+1]);}}
  $out=[];$places=0;$old=[];$new=[];
  $close=static function()use(&$old,&$new,&$out,&$places,$was,$ru,$now): void {
   foreach($new as $k){
    $b=$now[$k];$pair=null;foreach($old as $at=>$i){if($was[$i]['kind']===$b['kind']&&count($was[$i]['parts'])===count($b['parts'])){$pair=$i;unset($old[$at]);break;}}
    $parts=$b['parts'];$marked=false;
    foreach($parts as $x=>$t){
     if($pair!==null&&$was[$pair]['parts'][$x]===$t){$parts[$x]=$ru[$pair]['parts'][$x];continue;}
     if($t===''||$b['kind']==='source'&&$x===1){continue;}$parts[$x]=self::FIXED.(self::label($t)??$t);$marked=true;
    }
    if(!$marked){$parts[0]=self::FIXED.$parts[0];}$places++;$out[]=['parts'=>$parts]+$b;
   }
   foreach($old as $i){$places++;$out[]=['kind'=>'note','parts'=>[self::FIXED.'этого места больше нет.']]+$was[$i];}$old=$new=[];
  };
  for($i=$k=0;$i<$n||$k<$m;){
   if($i<$n&&$k<$m&&$same($i,$k)){$close();$out[]=['parts'=>$ru[$i]['parts']]+$now[$k];$i++;$k++;}
   elseif($k>=$m||$i<$n&&$best[$i+1][$k]>=$best[$i][$k+1]){$old[]=$i++;}else{$new[]=$k++;}
  }
  $close();return [$out,$places];
 }
 /** What a translation belongs to: the same texts in the same order. */
 public static function hash(array $texts): string {return hash('sha256',cdca_json($texts));}
}
