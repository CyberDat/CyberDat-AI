<?php
/** Document 8 on the article page: every text of the journalist has its own place, the rest comes from the frozen facts. An empty part is not there. */
defined('ABSPATH') || exit;
require_once __DIR__.'/c2/page.php';
require_once __DIR__.'/own-title.php';
require_once __DIR__.'/page-marks.php';
require_once __DIR__.'/version-view.php';require_once __DIR__.'/version-gaps.php';
function cdca_page_investigation(array $snapshot): ?array {
 $s=$snapshot['sources'][0]??[];return ($s['role']??'')==='vendor_investigation'?['publisher'=>(string)($s['publisher']['name']??''),'url'=>(string)($s['url']??''),'published_at'=>(string)($s['published_at']??'')]:null;
}
function cdca_page_render(array $doc,array $snapshot,array $options=[]): string {
 $e='cdca_article_escape';$support=$snapshot['story_support']??[];$facts=cdca_page_facts($doc,$snapshot);
 $inv=cdca_page_investigation($snapshot);$kev=cdca_story_has_kev($snapshot);$approved=!empty($options['reviewed'])||!empty($options['editor_approved']);$marks=$approved?[]:cdca_page_marks($doc,$snapshot);
 $prefix='c2-story-'.substr(hash('sha256',json_encode([$options['id']??'review',$doc])),0,12);
 // In the queue the owner corrects a text by pressing it: only the texts of the journalist get this frame.
 $own=!empty($options['edit'])?array_flip(array_column(CDCA_C2_Page::fields($doc),0)):[];$press=static fn(string $h,string $place)=>isset($own[$place])?'<span class="cdca-own" data-cdca-own="'.$e($place).'" role="button" tabindex="0">'.$h.'</span>':$h;
 // A visible mark leads to its text: such a place gets an address.
 $visible=array_values(array_filter($marks,static fn($m)=>$m['visible']));$marked=array_flip(array_column($visible,'place'));$anchors=[];$at=static function(string $place)use($marked,$prefix,&$anchors): string {if(!isset($marked[$place])||isset($anchors[$place])){return '';}$anchors[$place]=$prefix.'-'.str_replace(['/','_'],'-',$place);return ' id="'.$anchors[$place].'" style="scroll-margin-top:120px"';};
 $text=static function(string $t,string $place)use($e,$visible,$press,$at): string {
  $h=$e($t);foreach($visible as $m){if($m['place']!==''&&$m['place']!==$place||$m['text']===''){continue;}$s=$e($m['text']);if(str_contains($h,$s)&&!str_contains($h,'>'.$s.'</mark>')){$h=str_replace($s,'<mark class="cdca-term-warning" style="background:#fff1a8;color:#352900">'.$s.'</mark>',$h);}}
  $h=$press(preg_replace('/`([^`<>\n]{1,160})`/u','<code>$1</code>',$h),$place);$id=$at($place);return $id!==''?'<span class="cdca-marked"'.$id.'>'.$h.'</span>':$h;
 };
 $paras=static function(array $ps,string $place)use($text): string {$h='';foreach($ps as $i=>$p){$h.='<div class="cdca-story-paragraph"><p>'.$text($p,$place===''?'':(count($ps)>1||in_array($place,['what_happened','explanation'],true)?$place.'/'.$i:$place)).'</p></div>';}return $h;};
 $words=0;foreach(CDCA_C2_Page::fields($doc) as [,$t]){$words+=count(preg_split('/\s+/u',trim($t)));}
 $h='<article id="'.$prefix.'" class="cdca-article cdca-story" translate="no"><header class="cdca-article-heading"><div class="cdca-article-meta"><span class="cdca-article-badge'.($kev||$inv?' is-exploited':'').'">'.($kev?'Actively exploited':($inv?'Attack investigation':'Reported vulnerability')).'</span><span>Cybersecurity News · '.max(1,(int)ceil($words/200)).' min read</span></div><h1>'.$text($doc['headline'],'headline').'</h1>';
 $dek=trim(($doc['subheadline']!==''?$text($doc['subheadline'],'subheadline'):'').' '.$e(cdca_page_state($doc,$snapshot,$facts)));$h.=$dek!==''?'<p class="cdca-article-dek">'.$dek.'</p>':'';
 $h.=$inv?cdca_story_origin(['schema'=>'cyberdat-content-document/7','investigation'=>$inv]):'';
 $h.=cdca_article_byline($approved,$options).'</header>';
 $hero=$options['hero']??null;$h.=cdca_article_hero_safe($hero)?'<figure class="cdca-article-hero has-image"><img src="'.$e($hero['url']).'" width="1600" height="900" alt="'.$e($hero['alt']??'AI-generated illustration').'"></figure>':'<div class="cdca-article-hero is-placeholder"><span>Image will be added</span></div>';
 $h.='<div class="cdca-article-grid"><div class="cdca-article-main">';
 $box_at=$approved?null:strlen($h);      // the box of the owner, written when the addresses of its texts are known
 if($doc['in_short']){$h.='<section class="cdca-article-tldr"><h2>In 30 seconds</h2><ul>';foreach($doc['in_short'] as $i=>$t){$h.='<li>'.$text($t,'in_short/'.$i).'</li>';}$h.='</ul></section>';}
 if($doc['what_it_is']!==''){$h.='<section><h2>What it is</h2>'.$paras([$doc['what_it_is']],'what_it_is').'</section>';}
 if($doc['what_happened']){$h.='<section><h2>What happened</h2>'.$paras($doc['what_happened'],'what_happened').'</section>';}
 if($doc['steps']){$h.='<section><h2>How the attack works</h2>'.$paras($doc['explanation']??[],'explanation').'<ol class="cdca-article-steps"'.(empty($doc['explanation'])?'':' style="margin-top:22px"').'>';foreach($doc['steps'] as $i=>$p){$h.='<li><span class="cdca-article-step-label">Step '.($i+1).'</span><h3>'.$text($p['title'],'steps/'.$i.'/title').'</h3><p>'.$text($p['text'],'steps/'.$i.'/text').'</p></li>';}$h.='</ol></section>';}
 elseif($doc['attack']!==''||$doc['attacker_gets']!==''){$h.='<section><h2>How the attack works</h2>'.($doc['attack']!==''?$paras([$doc['attack']],'attack'):'').($doc['attacker_gets']!==''?'<div class="cdca-article-gain"><h3>What the attacker gets</h3><p>'.$text($doc['attacker_gets'],'attacker_gets').'</p></div>':'').'</section>';}
 if($doc['what_this_means']!==''){$h.='<section><h2>What this means</h2>'.$paras([$doc['what_this_means']],'what_this_means').'</section>';}
 $rows=$facts['affected_table'];$quoted=(bool)array_filter($doc['conditions'],static fn($t)=>str_contains($t,'“'));$grey=$doc['conditions']?'<p class="cdca-article-note">'.($quoted?'What decides whether you are affected. ':'').implode(' ',array_map(static fn($t)=>$text($t,'conditions'),$doc['conditions'])).'</p>':'';
 if($rows){$vendor=(string)($snapshot['scope']['target']['vendor']??'');$h.='<section'.$at('extra_rows').'><h2>Who is affected</h2><div class="cdca-article-table-wrap" role="region" aria-label="Affected and fixed versions" tabindex="0"><table><thead><tr><th>Component</th><th>Vulnerable</th><th>Fixed</th></tr></thead><tbody>';
  foreach($rows as $row){$h.='<tr>';foreach(['component','vulnerable','fixed'] as $k){$h.='<td class="cdca-article-'.($k==='fixed'&&($row[$k]===''||str_starts_with($row[$k],CDCA_VERSION_NONE))?'none">'.$e($row[$k]?:CDCA_VERSION_NONE):$k.'">'.$e($row[$k])).'</td>';}$h.='</tr>';}$h.='</tbody></table></div>'.($vendor!==''?'<p class="cdca-article-note">Source: '.$e($vendor).'</p>':'').$grey.'</section>';}
 elseif($grey!==''){$h.='<section'.$at('extra_rows').'><h2>Who is affected</h2>'.$grey.'</section>';}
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
 foreach(array_filter($box,static fn($v)=>$v!=='') as $label=>$value){$side.='<div><dt>'.$label.'</dt><dd class="cdca-article-fact-'.strtolower(str_replace(' ','_',$label)).'">'.($label==='Impact'&&$value===$doc['impact']?$text($value,'impact'):$e($value)).'</dd></div>';}
 $about=[];foreach($snapshot['sources']??[] as $s){if(($s['role']??'')==='cyberdat_context'){foreach($s['fragments']??[] as $f){if(($s['context_provenance']['field_map'][$f['id']]??'')==='about'){$about[$f['text']]=true;}}}}
 if($side!==''||$about){$h.='<aside class="cdca-article-sidebar" aria-label="Key facts and product context">'.($side!==''?'<section class="cdca-article-facts"><h2 class="screen-reader-text">Key facts</h2><dl>'.$side.'</dl></section>':'');
  if($about){$h.='<section class="cdca-article-about"><h2>About '.$e($support['product']??'the product').'</h2>';foreach(array_keys($about) as $t){$h.='<p>'.$e($t).'</p>';}$h.='</section>';}$h.='</aside>';}
 return ($box_at===null?$h:substr($h,0,$box_at).cdca_page_marks_box($marks,$snapshot,$anchors,$options['bulletin_journal']??null).substr($h,$box_at)).'</div></article>';
}
/** The frozen facts with the rows the worker read from the vendor's record: versions without a fix, or the whole table. */
function cdca_page_facts(array $doc,array $snapshot): array {
 $facts=(array)($snapshot['story_support']['facts']??[]);if(isset($doc['covered_cves'])){$facts['cve']=$doc['covered_cves'];}
 $extra=$doc['extra_rows']??[];$given=array_column($extra,'fixed');$table=is_array($facts['affected_table']??null)?$facts['affected_table']:[];
 // One line is one branch with one fix. A row that packs the fixes of several branches gives way to the rows of the article that take it apart.
 $table=array_values(array_filter($table,static function($row)use($given){$fixes=preg_split('/\s*[,;]\s*|\s+(?:and|or)\s+/u',trim((string)($row['fixed']??'')),-1,PREG_SPLIT_NO_EMPTY);return count($fixes)<2||(bool)array_diff($fixes,$given);}));
 $facts['affected_table']=cdca_version_gaps(cdca_version_view($table,$extra,$snapshot),$snapshot);$fixes=cdca_version_fixes($facts['affected_table']);
 // What stands beside the text is what the table says: the frozen list cuts "15.5.5-014" to 15.5.5.
 if($fixes||$facts['affected_table']){$facts['fixed_versions']=$fixes;}
 return $facts;
}
/** What the code knows for the line below the headline: that CISA confirms the attacks, and that there is a fix. */
function cdca_page_state(array $doc,array $snapshot,array $facts): string {
 $hit=cdca_story_exploited($snapshot,$doc['covered_cves']??[]);return trim(($hit?'CISA confirms attacks on '.cdca_story_listed($hit,' and ').'.':'').(!empty($facts['fixed_versions'])?' Fixed versions are out.':''));
}
/** What an attack does, by its usual names. Written as a title it is still no name: "via Server-Side Request Forgery (SSRF)". */
const CDCA_PAGE_ATTACK_WORDS='~\b(?:access|bypass|corruption|denial|deseriali[sz]ation|disclosure|elevation|escalation|execution|exposure|forgery|hijacking|inclusion|injection|leak|overflow|overwrite|privileges?|redirect|scripting|smuggling|spoofing|takeover|tampering|theft|traversal|upload|vulnerabilit(?:y|ies))\b~iu';
/**
 * The words of a phrase as they stand inside a sentence: "Unauthorized Information Disclosure" is "unauthorized information disclosure".
 * Only a word written as a title word (one capital, then small letters) can change; "RCE", "SQL", "JavaScript" never do. It keeps its
 * capital when it is the product or the vendor, or when the article or its sources write it with a capital in the middle of a sentence
 * and never without one ("Java", "Active Directory"). The usual name of an attack is no such proof.
 */
function cdca_page_plain_words(string $text,array $doc,array $snapshot): string {
 $s=$snapshot['story_support']??[];$own=array_map('mb_strtolower',array_filter([$s['product']??'',$snapshot['scope']['target']['vendor']??''],'is_string'));$told=$doc;unset($told['impact'],$told['marks'],$told['extra_rows']);
 $prose=[];$walk=static function($v)use(&$walk,&$prose){if(is_array($v)){foreach($v as $x){$walk($x);}}elseif(is_string($v)){$prose[]=$v;}};$walk($told);$article=implode("\n",$prose);$prose=[];foreach($snapshot['sources']??[] as $x){$walk(array_column((array)($x['fragments']??[]),'text'));}$sources=implode("\n",$prose);
 $before='(?<![\p{L}\p{N}._\/\\\\@#$-])';$after='(?![\p{L}\p{N}_\/\\\\(=-]|\.[\p{L}\p{N}])';$title='\p{Lu}[\p{L}\p{N}-]*';$names=[];
 foreach([$article,$sources] as $n=>$t){preg_match_all('~\p{Ll},? ('.$title.'(?: (?:(?:of|and|for|to|in|the) )?'.$title.')*)'.$after.'~u',$t,$m);$names[$n]=[];foreach($m[1] as $run){if(!preg_match(CDCA_PAGE_ATTACK_WORDS,$run)){foreach(explode(' ',$run) as $w){$names[$n][$w]=true;}}}}
 return preg_replace_callback('~'.$before.'\p{L}[\p{L}\p{N}]*(?:-[\p{L}\p{N}]+)*'.$after.'~u',static function($m)use($own,$article,$sources,$names,$before,$after){
  $w=$m[0];$low=mb_strtolower($w);if($w===$low||in_array($low,$own,true)||!preg_match('~^(?:An?|\p{L}\p{Ll}+(?:-\p{L}?\p{Ll}+)*)$~uD',$w)){return $w;}
  foreach([$article,$sources] as $n=>$t){if(preg_match('~'.$before.preg_quote($low,'~').$after.'~u',$t)){return $low;}if(isset($names[$n][$w])){return $w;}}return $low;
 },$text);
}
function cdca_page_sentence(string $text): string {return preg_match('~^\p{Ll}[\p{Ll}-]*(?![\p{L}\p{N}])~u',$text)?mb_strtoupper(mb_substr($text,0,1)).mb_substr($text,1):$text;}
/** The cover reads the old names. Its line has 60 characters at most: the headline, or the product and the impact. */
function cdca_page_cover(array $doc,array $snapshot): array {return cdca_page_cover_reads($doc,$snapshot)+$doc;}
/** Only what the cover reads: if this is the same, the picture is the same. */
function cdca_page_cover_reads(array $doc,array $snapshot): array {
 $s=$snapshot['story_support']??[];$facts=cdca_page_facts($doc,$snapshot);$inv=cdca_page_investigation($snapshot);$product=(string)($s['product']??'');$line=$doc['headline'];
 if(mb_strlen($line)>60){$said=cdca_page_plain_words($doc['impact'],$doc,$snapshot);$line=$product!==''&&$said!==''?$product.': '.$said:cdca_page_sentence($said);if(mb_strlen($line)>60){$line=cdca_page_sentence($said);}}
 return ['_story_profile'=>true,'schema'=>'cyberdat-content-document/4','headline_hook'=>$doc['headline'],'dek'=>$doc['subheadline'],'cover_line'=>$line,'affected_table'=>array_map(static fn($r)=>preg_match('/^(?:'.CDCA_VERSION_DISPUTE.'|'.CDCA_VERSION_NONE.')\b/',$r['fixed'])?['fixed'=>'']+$r:$r,$facts['affected_table']),'how_to_check'=>[],'related_cve'=>array_values(array_filter([$s['facts']['cve']??null])),
  'key_facts'=>$inv?['cve'=>null,'product'=>'Investigation by '.$inv['publisher'],'fixed_in'=>[],'cwe'=>[],'status'=>'reported','impact'=>'']:['cve'=>$s['facts']['cve']??null,'product'=>$product,'fixed_in'=>$facts['fixed_versions']??[],'fixed_whole'=>true,'cwe'=>$facts['cwe']??[],'status'=>cdca_story_has_kev($snapshot)?'known_exploited':'reported','impact'=>implode(' / ',$s['attack_types']??[])]];
}
