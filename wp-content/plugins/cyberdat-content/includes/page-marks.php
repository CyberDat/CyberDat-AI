<?php
/**
 * What the owner sees above a draft in the queue (owner 28.12). A mark is visible only when a person has to decide something: a fact
 * that could be neither confirmed nor corrected, sources that disagree, a bulletin that did not come, a version table that is not
 * certain. It says in Russian what is wrong and what to do, leads to its place in the article and to the source. Everything else is a
 * note of the machine about its own work and stands folded below, so that nothing is lost.
 */
defined('ABSPATH') || exit;require_once __DIR__.'/bulletin-reason.php';
/** code => [what is wrong, what to do] */
function cdca_page_mark_words(): array {
 $check='Откройте источник и сверьте. Если там этого нет, исправьте текст или уберите его.';$soften='Сравните с местом из источника и смягчите текст или уберите его.';
 return [
  'UNCONFIRMED'=>['Этот текст не удалось подтвердить по источнику.',$check],
  'NUMBER'=>['Здесь есть число, которого нет в источнике.',$check],'VERSION'=>['Здесь есть номер версии, которого нет в источнике.',$check],'DATE'=>['Здесь есть дата, которой нет в источнике.',$check],
  'NAME'=>['Здесь есть имя или название, которого нет в источнике.',$check],'QUOTE'=>['Цитата не совпадает с источником дословно.','Возьмите её из источника слово в слово или уберите кавычки.'],
  'SOURCES_DIFFER'=>['Источники говорят об этом разное.','Откройте их и решите, что оставить в статье.'],
  'NO_BULLETIN'=>['Бюллетень производителя не получен, статья написана по записи CVE.','Откройте бюллетень и сверьте с ним версии и советы.'],
  'TABLE_GAP'=>['Для одной из веток исправленная версия неизвестна.','Проверьте в источнике, вышло ли для неё обновление, и дополните раздел «Что делать».'],
  'CLAIM'=>['Это слова самой компании о себе, а здесь они звучат как факт.','Допишите, чьи это слова, или уберите оценку.'],
  'CAVEAT'=>['Источник говорит об этом с оговоркой, в статье её нет.','Сверьте с источником и верните оговорку.'],
  'AS_DUTY'=>['В источнике это совет или описание, а здесь звучит как обязанность.',$soften],'AS_DONE'=>['В источнике это только план, ожидание или проба, а здесь звучит как готовое.',$soften],
  'AS_RULE'=>['В источнике это один случай, а здесь звучит как общее правило.',$soften],'AS_SEVERAL'=>['В источнике это сказано об одном, а здесь сразу о нескольких.',$soften],'AS_MORE'=>['Здесь сказано сильнее, чем в источнике.',$soften],
  'TABLE_GUESSED'=>['Источник называет только исправленные версии, уязвимые выведены из них.','Проверьте, затронуты ли более старые ветки, которых в таблице нет.'],
 ];
}
/** A text that says more than the source: its mark carries the words of the source, and the owner reads them side by side. */
function cdca_page_mark_stronger(string $code): bool {return in_array($code,['AS_DUTY','AS_DONE','AS_RULE','AS_SEVERAL','AS_MORE'],true);}
/** The place in the words of the owner. */
function cdca_page_mark_place(string $place): string {
 $p=explode('/',$place);$n=(int)($p[1]??0)+1;
 return match($p[0]){'headline'=>'Заголовок','subheadline'=>'Подзаголовок','in_short'=>'Коротко, пункт '.$n,'what_it_is'=>'Что это такое','what_happened'=>'Что случилось, абзац '.$n,'explanation'=>'Как идёт атака, абзац '.$n,'steps'=>isset($p[1])?'Как идёт атака, шаг '.$n:'Как идёт атака',
  'attack'=>'Как идёт атака','attacker_gets'=>'Что получает атакующий','impact'=>'Последствия, в сводке','what_this_means'=>'Что это значит','extra_rows'=>'Таблица версий','conditions'=>'Строка под таблицей версий','update'=>'Что делать, обновление','what_to_do'=>isset($p[1])?'Что делать, пункт '.$n:'Что делать','unknowns'=>'Чего мы не знаем',default=>class_exists('CDCA_AI_Document',false)?CDCA_AI_Document::name($place):'Вся статья'};
}
/** Drafts of the older workers have one code for all doubts, their reason tells which it is. */
function cdca_page_mark_code(array $m): string {
 if($m['code']!=='UNSURE'){return $m['code'];}
 if($m['place']==='extra_rows'){return str_starts_with($m['why'],'the job holds only the CVE record')?'NO_BULLETIN':(str_starts_with($m['why'],'the source names only')?'TABLE_GUESSED':'TABLE_GAP');}
 return $m['text']!==''?'UNCONFIRMED':'UNSURE';
}
/** [['code','place','text','why','visible','wrong','todo']]: the marks of the worker and the five checks of the server, made anew for the text as it stands now. */
function cdca_page_marks(array $doc,array $snapshot): array {
 $places=array_column(CDCA_C2_Page::fields($doc),1,0);$five=['NUMBER','VERSION','DATE','NAME','COPIED','QUOTE'];$say=cdca_page_mark_words();$out=[];$seen=[];
 $add=static function(array $m)use(&$out,&$seen,$say,$places): void {
  // A text without a place, or one that has moved, is looked up in the article.
  if($m['text']!==''&&isset($say[$m['code']])&&!str_contains($places[$m['place']]??'',$m['text'])){foreach($places as $p=>$t){if(str_contains($t,$m['text'])){$m['place']=$p;break;}}}
  // One text, one line: what the checks of the server name exactly comes before the doubt of the worker.
  $key=$m['text']!==''&&isset($say[$m['code']])?$m['place'].'|'.$m['text']:$m['code'].'|'.$m['place'].'|'.$m['why'];if(isset($seen[$key])){$m['code']=isset($say[$m['code']])?'UNSURE':$m['code'];}$seen[$key]=true;
  $w=$say[$m['code']]??null;$out[]=$m+['visible'=>$w!==null,'wrong'=>$w[0]??'','todo'=>$w[1]??''];
 };
 foreach(CDCA_C2_Page::check($doc,CDCA_C2_Page::source($snapshot)) as $f){$add(['code'=>strtoupper($f['kind']),'place'=>$f['place'],'text'=>$f['sentence'],'why'=>$f['what']]);}
 $mine=array_values(array_filter($doc['marks']??[],static fn($m)=>!in_array($m['code'],$five,true)));foreach($mine as &$m){$m=['code'=>cdca_page_mark_code($m)]+$m;}unset($m);
 // The material has no word of the vendor itself, or only its record in the CVE list, and the worker did not say so.
 if(!in_array('NO_BULLETIN',array_column($mine,'code'),true)&&!array_filter($snapshot['sources']??[],static fn($s)=>($s['role']??'')==='vendor_investigation'||(($s['role']??'')==='vendor_advisory'&&empty($s['cna_record'])))){$mine[]=['code'=>'NO_BULLETIN','place'=>'','text'=>'','why'=>'the material holds no bulletin of the vendor'];}
 // Without the bulletin the table is not certain either, and one look into the bulletin settles both.
 $no=in_array('NO_BULLETIN',array_column($mine,'code'),true);foreach($mine as $m){if($no&&in_array($m['code'],['TABLE_GAP','TABLE_GUESSED'],true)){$m['code']='UNSURE';}$add($m);}
 return $out;
}
/** [[address, words]] where a mark is looked up: the text of the vendor or of the report, for a bulletin that did not come its address in the catalog. */
function cdca_page_mark_sources(string $code,array $snapshot): array {
 $safe=static function($u): string {$u=cdca_source_page($u);$p=is_string($u)&&$u!==''?parse_url($u):false;return $p&&($p['scheme']??'')==='https'&&!isset($p['user'])&&!isset($p['pass'])&&!preg_match('/[\x00-\x20]/',$u)?$u:'';};
 if(($snapshot['schema']??'')==='cyberdat-ai-news-evidence/1'){$all=array_values(array_filter($snapshot['sources'],static fn($s)=>$safe($s['url'])!==''));return array_map(static fn($s)=>[$safe($s['url']),count($all)>1?'Открыть: '.$s['publisher']:'Открыть источник'],array_slice($all,0,3));}
 $by=['bulletin'=>'','report'=>'','record'=>'','nvd'=>'','kev'=>''];
 foreach($snapshot['sources']??[] as $s){$k=['vendor_advisory'=>empty($s['cna_record'])?'bulletin':'record','vendor_investigation'=>'report','nvd'=>'nvd','cisa_kev'=>'kev'][$s['role']??'']??null;if($k!==null&&$by[$k]===''){$by[$k]=$safe($s['url']??'');}}
 if($code==='NO_BULLETIN'){foreach($snapshot['reference_links']??[] as $r){$u=$safe($r['url']??'');$host=$u!==''?(string)parse_url($u,PHP_URL_HOST):'';if($host!==''&&!preg_match('~(?:^|\.)(?:cisa\.gov|nist\.gov|cve\.org|github\.com|githubusercontent\.com)$~D',$host)){return [[$u,'Открыть бюллетень']];}}}
 $have=array_filter($by);if($code==='SOURCES_DIFFER'){$names=['bulletin'=>'Открыть бюллетень','report'=>'Открыть отчёт','record'=>'Открыть запись CVE','nvd'=>'Открыть NVD','kev'=>'Открыть каталог CISA'];return array_map(static fn($k)=>[$have[$k],$names[$k]],array_slice(array_keys($have),0,3));}
 return $have?[[reset($have),'Открыть источник']]:[];
}
/** The box above the draft. $anchors: place => id of its element on the page. */
function cdca_page_marks_box(array $marks,array $snapshot,array $anchors,?array $journal=null): string {
 $e='cdca_article_escape';$visible=array_values(array_filter($marks,static fn($m)=>$m['visible']));$rest=array_values(array_filter($marks,static fn($m)=>!$m['visible']));
 $link='color:#0a4b78;text-decoration:underline';$h='<section class="cdca-article-marks'.($visible?'':' is-clear').'" lang="ru" style="padding:16px 20px;border-radius:12px;'.($visible?'background:#fff1a8;color:#352900':'background:#d9f5e1;color:#0b3d1e').'">';
 if($visible){
  $h.='<h2 style="margin:0 0 8px;color:#352900;font-size:1rem">Проверьте перед публикацией: '.count($visible).'</h2><ul style="margin:0;padding-left:20px">';
  foreach($visible as $m){
   $id=$anchors[$m['place']]??$anchors[explode('/',$m['place'])[0]]??null;$where=cdca_page_mark_place($m['place']);$h.='<li style="margin:0 0 10px;color:#352900">'.($id!==null?'<a class="cdca-mark-jump" href="#'.$e($id).'" style="'.$link.'"><strong>'.$e($where).'</strong></a>':'<strong>'.$e($where).'</strong>').'. '.$e($m['wrong']).' '.$e($m['todo']);
   if(cdca_page_mark_stronger($m['code'])&&$m['why']!==''){$h.=' В источнике: <q lang="en">'.$e($m['why']).'</q>';}
   // A bulletin that did not come: every address with its reason.
   if($m['code']==='NO_BULLETIN'){$links=[];foreach(cdca_bulletin_missing($snapshot,$journal) as [$url,$why]){$links[]=' '.$e($why).($url!==''?' <a href="'.$e($url).'" target="_blank" rel="noopener noreferrer" style="'.$link.'">Открыть бюллетень</a>':'');}$h.=implode('',$links).'</li>';continue;}
   foreach(cdca_page_mark_sources($m['code'],$snapshot) as [$url,$words]){$h.=' <a href="'.$e($url).'" target="_blank" rel="noopener noreferrer" style="'.$link.'">'.$e($words).'</a>';}$h.='</li>';
  }
  $h.='</ul>';
 }else{$h.='<p style="margin:0;color:#0b3d1e"><strong>Замечаний нет</strong></p>';}
 if($rest){$h.='<details class="cdca-article-technical" style="margin-top:10px;font-size:.875rem"><summary style="cursor:pointer">Технические подробности: '.count($rest).'</summary><ul lang="en" style="margin:8px 0 0;padding-left:20px">';
  foreach($rest as $m){$h.='<li style="color:inherit"><code>'.$e($m['code']).'</code> '.$e(implode(' · ',array_filter([$m['place'],$m['text'],$m['why']],static fn($x)=>$x!==''))).'</li>';}$h.='</ul></details>';}
 return $h.'</section>';
}
