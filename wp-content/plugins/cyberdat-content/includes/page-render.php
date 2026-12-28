<?php
/** Document 8 on the article page: every text of the journalist has its own place, the rest comes from the frozen facts. An empty part is not there. */
defined('ABSPATH') || exit;
require_once __DIR__.'/c2/page.php';
require_once __DIR__.'/own-title.php';
function cdca_page_investigation(array $snapshot): ?array {
 $s=$snapshot['sources'][0]??[];return ($s['role']??'')==='vendor_investigation'?['publisher'=>(string)($s['publisher']['name']??''),'url'=>(string)($s['url']??''),'published_at'=>(string)($s['published_at']??'')]:null;
}
/** What the editor of the site should look at, never shown to a reader: [code, place, sentence, why]. */
function cdca_page_marks(array $doc,array $snapshot): array {
 $say=['UNSURE'=>'Сверьте с источником','REMOVED'=>'Убрано: этого нет в источнике','LONG'=>'Длиннее своего места','NO_ATTACK'=>'Ничего о том, как идёт атака','SHORT_ON_FACTS'=>'Коротко: в источниках мало фактов','NO_ANSWER'=>'Не хватает части: модель не дала годного ответа','LONG_SOURCE'=>'Длинный источник, прочитан по частям',
  'NUMBER'=>'Числа нет в источнике','VERSION'=>'Версии нет в источнике','DATE'=>'Даты нет в источнике','NAME'=>'Имени нет в источнике','COPIED'=>'Слово в слово из источника','QUOTE'=>'Цитата не совпадает с источником'];$out=[];
 foreach($doc['marks']??[] as $m){if(in_array($m['code'],['NUMBER','VERSION','DATE','NAME','COPIED','QUOTE'],true)){continue;}$out[]=['label'=>$say[$m['code']]??$m['code']]+$m;}
 foreach(CDCA_C2_Page::check($doc,CDCA_C2_Page::source($snapshot)) as $f){$code=strtoupper($f['kind']);$out[]=['code'=>$code,'label'=>$say[$code],'place'=>$f['place'],'text'=>$f['sentence'],'why'=>$f['what']];}
 return $out;
}
function cdca_page_render(array $doc,array $snapshot,array $options=[]): string {
 $e='cdca_article_escape';$support=$snapshot['story_support']??[];$facts=cdca_page_facts($doc,$snapshot);
 $inv=cdca_page_investigation($snapshot);$kev=cdca_story_has_kev($snapshot);$approved=!empty($options['reviewed'])||!empty($options['editor_approved']);$marks=$approved?[]:cdca_page_marks($doc,$snapshot);
 $prefix='c2-story-'.substr(hash('sha256',json_encode([$options['id']??'review',$doc])),0,12);
 // In the queue the owner corrects a text by pressing it: only the texts of the journalist get this frame.
 $own=!empty($options['edit'])?array_flip(array_column(CDCA_C2_Page::fields($doc),0)):[];$press=static fn(string $h,string $place)=>isset($own[$place])?'<span class="cdca-own" data-cdca-own="'.$e($place).'" role="button" tabindex="0">'.$h.'</span>':$h;
 $text=static function(string $t,string $place)use($e,$marks,$press): string {
  $h=$e($t);foreach($marks as $m){if($m['place']!==''&&$m['place']!==$place||$m['text']===''||in_array($m['code'],['LONG','REMOVED'],true)){continue;}$s=$e($m['text']);if(str_contains($h,$s)&&!str_contains($h,'>'.$s.'</mark>')){$h=str_replace($s,'<mark class="cdca-term-warning" style="background:#fff1a8;color:#352900">'.$s.'</mark>',$h);}}
  return $press(preg_replace('/`([^`<>\n]{1,160})`/u','<code>$1</code>',$h),$place);
 };
 $paras=static function(array $ps,string $place)use($text): string {$h='';foreach($ps as $i=>$p){$h.='<div class="cdca-story-paragraph"><p>'.$text($p,$place===''?'':(count($ps)>1||$place==='what_happened'?$place.'/'.$i:$place)).'</p></div>';}return $h;};
 $words=0;foreach(CDCA_C2_Page::fields($doc) as [,$t]){$words+=count(preg_split('/\s+/u',trim($t)));}
 $h='<article id="'.$prefix.'" class="cdca-article cdca-story" translate="no"><header class="cdca-article-heading"><div class="cdca-article-meta"><span class="cdca-article-badge'.($kev||$inv?' is-exploited':'').'">'.($kev?'Actively exploited':($inv?'Attack investigation':'Reported vulnerability')).'</span><span>Cybersecurity News · '.max(1,(int)ceil($words/200)).' min read</span></div><h1>'.$text($doc['headline'],'headline').'</h1>';
 $dek=trim(($doc['subheadline']!==''?$text($doc['subheadline'],'subheadline'):'').' '.$e(cdca_page_state($doc,$snapshot,$facts)));$h.=$dek!==''?'<p class="cdca-article-dek">'.$dek.'</p>':'';
 $h.=$inv?cdca_story_origin(['schema'=>'cyberdat-content-document/7','investigation'=>$inv]):'';
 $day=is_string($options['date']??null)?trim($options['date']):'';$h.='<p class="cdca-article-review">CyberDat Editorial · '.($approved?'Reviewed by a human editor':'AI-assisted draft — not reviewed').($day!==''?' · '.$e($day):'').'</p></header>';
 $hero=$options['hero']??null;$h.=cdca_article_hero_safe($hero)?'<figure class="cdca-article-hero has-image"><img src="'.$e($hero['url']).'" width="1600" height="900" alt="'.$e($hero['alt']??'AI-generated illustration').'"><figcaption>Illustration: AI-generated</figcaption></figure>':'<div class="cdca-article-hero is-placeholder"><span>Image will be added</span></div>';
 $h.='<div class="cdca-article-grid"><div class="cdca-article-main">';
 if($marks){$h.='<section class="cdca-article-marks" style="padding:16px 20px;border-radius:12px;background:#fff1a8;color:#352900"><h2 style="margin:0 0 8px;color:#352900;font-size:1rem">Для редактора, читателям не видно</h2><ul>';foreach($marks as $m){$h.='<li>'.$e($m['label']).($m['text']!==''?': '.$e($m['text']):'').($m['why']!==''?' ('.$e($m['why']).')':'').'</li>';}$h.='</ul></section>';}
 if($doc['in_short']){$h.='<section class="cdca-article-tldr"><h2>In 30 seconds</h2><ul>';foreach($doc['in_short'] as $i=>$t){$h.='<li>'.$text($t,'in_short/'.$i).'</li>';}$h.='</ul></section>';}
 if($doc['what_it_is']!==''){$h.='<section><h2>What it is</h2>'.$paras([$doc['what_it_is']],'what_it_is').'</section>';}
 if($doc['what_happened']){$h.='<section><h2>What happened</h2>'.$paras($doc['what_happened'],'what_happened').'</section>';}
 if($doc['steps']){$h.='<section><h2>How the attack works</h2><ol class="cdca-article-steps">';foreach($doc['steps'] as $i=>$p){$h.='<li><span class="cdca-article-step-label">Step '.($i+1).'</span><h3>'.$text($p['title'],'steps/'.$i.'/title').'</h3><p>'.$text($p['text'],'steps/'.$i.'/text').'</p></li>';}$h.='</ol></section>';}
 elseif($doc['attack']!==''||$doc['attacker_gets']!==''){$h.='<section><h2>How the attack works</h2>'.($doc['attack']!==''?$paras([$doc['attack']],'attack'):'').($doc['attacker_gets']!==''?'<div class="cdca-article-gain"><h3>What the attacker gets</h3><p>'.$text($doc['attacker_gets'],'attacker_gets').'</p></div>':'').'</section>';}
 if($doc['what_this_means']!==''){$h.='<section><h2>What this means</h2>'.$paras([$doc['what_this_means']],'what_this_means').'</section>';}
 $rows=$facts['affected_table'];$quoted=(bool)array_filter($doc['conditions'],static fn($t)=>str_contains($t,'“'));$grey=$doc['conditions']?'<p class="cdca-article-note">'.($quoted?'What decides whether you are affected. ':'').implode(' ',array_map(static fn($t)=>$text($t,'conditions'),$doc['conditions'])).'</p>':'';
 if($rows){$vendor=(string)($snapshot['scope']['target']['vendor']??'');$h.='<section><h2>Who is affected</h2><div class="cdca-article-table-wrap" role="region" aria-label="Affected and fixed versions" tabindex="0"><table><thead><tr><th>Component</th><th>Vulnerable</th><th>Fixed</th></tr></thead><tbody>';
  foreach($rows as $row){$h.='<tr>';foreach(['component','vulnerable','fixed'] as $k){$h.='<td class="cdca-article-'.($k==='fixed'&&$row[$k]===''?'none">No fix named':$k.'">'.$e($row[$k])).'</td>';}$h.='</tr>';}$h.='</tbody></table></div>'.($vendor!==''?'<p class="cdca-article-note">Source: '.$e($vendor).'</p>':'').$grey.'</section>';}
 elseif($grey!==''){$h.='<section><h2>Who is affected</h2>'.$grey.'</section>';}
 $todo=array_merge($doc['update']!==''?['update'=>$doc['update']]:[],$doc['what_to_do']);
 if($todo){$h.='<section><h2>What to do</h2><ul class="cdca-article-todo">';foreach($todo as $i=>$t){$h.='<li><span class="cdca-article-checkbox" aria-hidden="true"></span><div><p>'.$text($t,$i==='update'?'update':'what_to_do/'.$i).'</p></div></li>';}$h.='</ul></section>';}
 if($doc['unknowns']!==''){$h.='<section class="cdca-article-unknowns"><h2>'.$e("What we don't know").'</h2>'.$paras([$doc['unknowns']],'unknowns').'</section>';}
 $h.='<section class="cdca-article-sources"><h2>Sources</h2><ol>';$seen=[];
 foreach($snapshot['sources']??[] as $s){if(!in_array($s['id'],$doc['source_ids'],true)){continue;}$url=cdca_source_page($s['url']??'');$p=is_string($url)&&$url!==''?parse_url($url):false;$own=($s['role']??'')==='cyberdat_context';
  $title=cdca_source_title($s);$note=$own?'CyberDat, about the product':cdca_story_source_note($s,$facts,['investigation'=>$inv??[]],$snapshot);
  $safe=$p&&($p['scheme']??'')==='https'&&!isset($p['user'])&&!isset($p['pass'])&&!preg_match('/[\x00-\x20]/',$url);if(isset($seen[$key=$title.'|'.$url])){continue;}$seen[$key]=true;
  $h.='<li>'.($safe?'<a href="'.$e($url).'" rel="noopener noreferrer">'.$e($title).'</a>':$e($title)).($note!==''?'<span> — '.$e($note).'</span>':'').'</li>';}
 $h.='</ol></section></div>';
 $box=$inv?['Investigation by'=>$inv['publisher'],'Published'=>cdca_story_day($inv['published_at'])]:array_merge(cdca_story_key_facts($doc,$snapshot,$facts));$side='';
 foreach(array_filter($box,static fn($v)=>$v!=='') as $label=>$value){$side.='<div><dt>'.$label.'</dt><dd class="cdca-article-fact-'.strtolower(str_replace(' ','_',$label)).'">'.($label==='Impact'&&$value===$doc['impact']?$press($e($value),'impact'):$e($value)).'</dd></div>';}
 $about=[];foreach($snapshot['sources']??[] as $s){if(($s['role']??'')==='cyberdat_context'){foreach($s['fragments']??[] as $f){if(($s['context_provenance']['field_map'][$f['id']]??'')==='about'){$about[$f['text']]=true;}}}}
 if($side!==''||$about){$h.='<aside class="cdca-article-sidebar" aria-label="Key facts and product context">'.($side!==''?'<section class="cdca-article-facts"><h2 class="screen-reader-text">Key facts</h2><dl>'.$side.'</dl></section>':'');
  if($about){$h.='<section class="cdca-article-about"><h2>About '.$e($support['product']??'the product').'</h2>';foreach(array_keys($about) as $t){$h.='<p>'.$e($t).'</p>';}$h.='</section>';}$h.='</aside>';}
 return $h.'</div></article>';
}
/** The frozen facts with the rows the worker read from the vendor's record: versions without a fix, or the whole table. */
function cdca_page_facts(array $doc,array $snapshot): array {
 $facts=(array)($snapshot['story_support']['facts']??[]);if(isset($doc['covered_cves'])){$facts['cve']=$doc['covered_cves'];}
 $extra=$doc['extra_rows']??[];$given=array_column($extra,'fixed');$table=is_array($facts['affected_table']??null)?$facts['affected_table']:[];
 // One line is one branch with one fix. A row that packs the fixes of several branches gives way to the rows of the article that take it apart.
 $table=array_values(array_filter($table,static function($row)use($given){$fixes=preg_split('/\s*[,;]\s*|\s+(?:and|or)\s+/u',trim((string)($row['fixed']??'')),-1,PREG_SPLIT_NO_EMPTY);return count($fixes)<2||(bool)array_diff($fixes,$given);}));
 $facts['affected_table']=array_merge($table,$extra);
 if(empty($facts['fixed_versions'])){$facts['fixed_versions']=array_values(array_unique(array_filter(array_column($doc['extra_rows']??[],'fixed'),static fn($v)=>$v!==''&&!str_starts_with($v,'see '))));}
 return $facts;
}
/** What the code knows for the line below the headline: that CISA confirms the attacks, and that there is a fix. */
function cdca_page_state(array $doc,array $snapshot,array $facts): string {
 $hit=cdca_story_exploited($snapshot,$doc['covered_cves']??[]);return trim(($hit?'CISA confirms attacks on '.cdca_story_listed($hit,' and ').'.':'').(!empty($facts['fixed_versions'])?' Fixed versions are out.':''));
}
/** The cover reads the old names. Its line has 60 characters at most: the headline, or the product and the impact. */
function cdca_page_cover(array $doc,array $snapshot): array {return cdca_page_cover_reads($doc,$snapshot)+$doc;}
/** Only what the cover reads: if this is the same, the picture is the same. */
function cdca_page_cover_reads(array $doc,array $snapshot): array {
 $s=$snapshot['story_support']??[];$facts=cdca_page_facts($doc,$snapshot);$inv=cdca_page_investigation($snapshot);$product=(string)($s['product']??'');$line=$doc['headline'];
 if(mb_strlen($line)>60){$line=$product!==''&&$doc['impact']!==''?$product.': '.mb_strtolower(mb_substr($doc['impact'],0,1)).mb_substr($doc['impact'],1):$doc['impact'];}if(mb_strlen($line)>60){$line=$doc['impact'];}
 return ['_story_profile'=>true,'schema'=>'cyberdat-content-document/4','headline_hook'=>$doc['headline'],'dek'=>$doc['subheadline'],'cover_line'=>$line,'affected_table'=>$facts['affected_table'],'how_to_check'=>[],'related_cve'=>array_values(array_filter([$s['facts']['cve']??null])),
  'key_facts'=>$inv?['cve'=>null,'product'=>'Investigation by '.$inv['publisher'],'fixed_in'=>[],'cwe'=>[],'status'=>'reported','impact'=>'']:['cve'=>$s['facts']['cve']??null,'product'=>$product,'fixed_in'=>array_values(array_unique(array_filter(array_column($facts['affected_table'],'fixed')))),'cwe'=>$facts['cwe']??[],'status'=>cdca_story_has_kev($snapshot)?'known_exploited':'reported','impact'=>implode(' / ',$s['attack_types']??[])]];
}
