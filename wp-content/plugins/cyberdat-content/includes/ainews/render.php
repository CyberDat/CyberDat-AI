<?php
/** The draft of AI News in the queue: the blocks of the finished page, the box of the owner above them, every text open for a correction. */
declare(strict_types=1);
defined('ABSPATH') || exit;
function cdca_ai_render(array $doc,array $snapshot,array $options=[]): string {
 $e='cdca_article_escape';$approved=!empty($options['reviewed'])||!empty($options['editor_approved']);$marks=$approved?[]:CDCA_AI_Document::marks($doc,$snapshot);$prefix='ai-news-'.substr(hash('sha256',json_encode([$options['id']??'review',$doc])),0,12);
 $fields=CDCA_AI_Document::fields($doc);$own=!empty($options['edit'])?array_flip(array_column($fields,0)):[];$visible=array_values(array_filter($marks,static fn($m)=>$m['visible']));$marked=array_flip(array_column($visible,'place'));$anchors=[];
 $text=static function(string $t,string $place)use($e,$visible,$own,$marked,$prefix,&$anchors): string {
  $h=$e($t);foreach($visible as $m){if($m['place']!==$place||$m['text']===''){continue;}$x=$e($m['text']);if(str_contains($h,$x)&&!str_contains($h,'>'.$x.'</mark>')){$h=str_replace($x,'<mark class="cdca-term-warning" style="background:#fff1a8;color:#352900">'.$x.'</mark>',$h);}}
  if(isset($own[$place])){$h='<span class="cdca-own" data-cdca-own="'.$e($place).'" role="button" tabindex="0">'.$h.'</span>';}
  if(!isset($marked[$place])||isset($anchors[$place])){return $h;}$anchors[$place]=$prefix.'-'.str_replace(['/','_'],'-',$place);return '<span class="cdca-marked" id="'.$anchors[$place].'" style="scroll-margin-top:120px">'.$h.'</span>';
 };
 $words=0;foreach($fields as [,$t]){$words+=count(preg_split('/\s+/u',trim($t)));}
 $h='<article id="'.$prefix.'" class="cdca-article cdca-story cdca-ai-news" translate="no"><header class="cdca-article-heading"><div class="cdca-article-meta"><span class="cdca-article-badge">AI News</span><span>'.$e(cdan_types()[$doc['type']]['label']).' · '.max(1,(int)ceil($words/200)).' min read</span></div><h1>'.$text($doc['headline'],'headline').'</h1><p class="cdca-article-dek">'.$text($doc['dek'],'dek').'</p><p class="cdca-article-review">CyberDat Editorial · '.($approved?'Reviewed by a human editor':'AI-assisted draft — not reviewed').'</p></header>';
 $hero=$options['hero']??null;$h.=cdca_article_hero_safe($hero)?'<figure class="cdca-article-hero has-image"><img src="'.$e($hero['url']).'" width="1600" height="900" alt="'.$e($hero['alt']??'AI-generated illustration').'"><figcaption>Illustration: AI-generated</figcaption></figure>':'<div class="cdca-article-hero is-placeholder"><span>Image will be added</span></div>';
 $h.='<div class="cdca-article-grid"><div class="cdca-article-main">';$box=strlen($h);$h.='<section class="cdca-article-tldr"><h2>In 30 seconds</h2><ul>';foreach($doc['short_version'] as $i=>$t){$h.='<li>'.$text($t,'short_version/'.$i).'</li>';}$h.='</ul></section>';
 foreach(cdan_sections($doc['type']) as $k=>$label){
  $chart=$k==='the_numbers'?$doc['chart_rows']:[];$commands=$k==='how_to_try'?$doc['commands']:'';if(empty($doc[$k])&&!$chart&&$commands===''){continue;}
  $h.='<section'.($k==='unknowns'?' class="cdca-article-unknowns"':'').'><h2>'.$e($label).'</h2>';
  if($chart){$h.='<div class="cdca-article-table-wrap"><table><caption>'.$e($doc['chart_caption']).'</caption><tbody>';foreach($chart as $r){$h.='<tr><td>'.$e($r['label']).'</td><td>'.$e($r['value']).'</td></tr>';}$h.='</tbody></table></div><p class="cdca-article-note">Source: '.$e($doc['chart_by']).'</p>';}
  foreach($doc[$k]??[] as $i=>$t){$h.='<div class="cdca-story-paragraph"><p>'.$text($t,$k.'/'.$i).'</p></div>';}if($commands!==''){$h.='<pre><code>'.$e($commands).'</code></pre>';}$h.='</section>';
 }
 $h.='<section class="cdca-article-sources"><h2>Sources</h2><ol>';foreach($snapshot['sources']??[] as $s){$ok=preg_match('~^https://[^\s<>"@]+$~D',$s['url'])===1;$h.='<li>'.($ok?'<a href="'.$e($s['url']).'" rel="noopener noreferrer">'.$e($s['title']).'</a>':$e($s['title'])).'<span> — '.$e(implode(', ',array_filter([$s['publisher'],$s['published_at']]))).'</span></li>';}$h.='</ol></section></div>';
 $h.='<aside class="cdca-article-sidebar" aria-label="Key facts"><section class="cdca-article-facts"><h2 class="screen-reader-text">Key facts</h2><dl>';foreach($doc['key_facts'] as $i=>$f){$h.='<div><dt>'.$e($f['name']).'</dt><dd>'.$text($f['value'],'key_facts/'.$i.'/value').'</dd></div>';}$h.='</dl></section>';
 if($doc['term_name']!==''){$h.='<section class="cdca-article-about"><h2>'.$text($doc['term_name'],'term_name').'</h2><p>'.$text($doc['term_text'],'term_text').'</p></section>';}
 if(!$approved){$h.='<section class="cdca-article-about"><h2>Cover line</h2><p>'.$text($doc['cover_line'],'cover_line').'</p></section>';}$h.='</aside>';
 return ($approved?$h:substr($h,0,$box).cdca_page_marks_box($marks,$snapshot,$anchors).substr($h,$box)).'</div></article>';
}
