<?php
/** One inert renderer for editor review, WordPress draft preview and theme article. */
defined('ABSPATH') || exit;
require_once __DIR__.'/story-render.php';
function cdca_article_escape($value){return str_replace(['[',']'],['&#91;','&#93;'],htmlspecialchars((string)$value,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8'));}
function cdca_article_v3($doc){return is_array($doc)&&in_array($doc['schema']??'',['cyberdat-content-document/3','cyberdat-content-document/4','cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8','cyberdat-ai-news-document/1'],true);}
/** Match the local private image endpoint or a credential-free HTTPS image. Never model HTML. */
function cdca_article_hero_safe($hero): bool {
 $url=is_array($hero)?($hero['url']??null):null;
 if(!is_string($url)||preg_match('/[\x00-\x20<>]/',$url)){return false;}
 $parts=parse_url($url);if($parts===false||isset($parts['user'])||isset($parts['pass'])){return false;}
 return ($parts['scheme']??'')==='https'||(!isset($parts['scheme'])&&!isset($parts['host'])&&str_starts_with($url,'/wp-admin/'));
}
/** The grey line below the headline: who, who checked it, whether the picture is made by a model, the day. */
function cdca_article_byline(bool $approved,array $options): string {
 $day=is_string($options['date']??null)?trim($options['date']):'';
 return '<p class="cdca-article-review">'.implode(' · ',array_filter(['CyberDat Editorial',$approved?'Reviewed by a human editor':'AI-assisted draft — not reviewed',cdca_article_hero_safe($options['hero']??null)?'AI illustration':'',cdca_article_escape($day)],static fn($t)=>$t!=='')).'</p>';
}
function cdca_article_render(array $doc,array $snapshot,array $options=[]): string {
 if(!cdca_article_v3($doc)){return '';}
 if(function_exists('cdca_publication_render_reviewed')&&cdca_publication_render_reviewed($doc,$options)){$options['reviewed']=true;}
 if($doc['schema']==='cyberdat-ai-news-document/1'){return class_exists('CDCA_AI_Document',false)?cdca_ai_render($doc,$snapshot,$options):'';}
 if(in_array($doc['schema']??'',['cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8'],true)){return cdca_story_render($doc,$snapshot,$options);}
 $prefix='c2-article-'.substr(hash('sha256',json_encode([$options['id']??'review',$doc])),0,12);$sources=[];$refs=[];
 foreach($snapshot['sources']??[] as $s){$sources[$s['id']]=$s;}
 foreach($doc['sources']??[] as $s){if(isset($sources[$s['source_id']??''])&&is_int($s['number']??null)){$refs[$s['number']]=$s;}}
 $cite=static function($number)use($prefix,$refs): string {return isset($refs[$number])?'<sup class="cdca-article-citation"><a href="#'.$prefix.'-source-'.$number.'" aria-label="Source '.$number.'">['.$number.']</a></sup>':'';};
 $text=static function($raw,string $field='')use($cite,$doc): string {
  // Escape every segment first; the only generated links are validated numeric local anchors.
  $pieces=preg_split('/(\[[1-9][0-9]?\])/',(string)$raw,-1,PREG_SPLIT_DELIM_CAPTURE);$html='';$inline=[];
  foreach($pieces as $piece){if(preg_match('/^\[([1-9][0-9]?)\]$/D',$piece,$m)){$n=(int)$m[1];$inline[]=$n;$html.=$cite($n);}else{$html.=cdca_article_escape($piece);}}
  $added=[];foreach($doc['attributions']??[] as $a){$n=$a['marker']??null;if(($a['field']??'')===$field&&is_int($n)&&!in_array($n,$inline,true)&&!isset($added[$n])){$html.=$cite($n);$added[$n]=true;}}
  return $html;
 };
 $status=$doc['key_facts']['status']??'unknown';$labels=['known_exploited'=>'Known exploited · CISA KEV','reported'=>'Reported vulnerability','unknown'=>'Status not supplied'];$badge=$labels[$status]??$labels['unknown'];
 $h='<article id="'.$prefix.'" class="cdca-article" translate="no"><header class="cdca-article-heading"><div class="cdca-article-meta"><span class="cdca-article-badge'.($status==='known_exploited'?' is-exploited':'').'">'.cdca_article_escape($badge).'</span><span>Cybersecurity News</span></div><h1>'.$text($doc['headline_hook']??'','/headline_hook').'</h1><p class="cdca-article-dek">'.$text($doc['dek']??'','/dek').'</p>'.cdca_article_byline(!empty($options['reviewed'])||!empty($options['editor_approved']),$options).'</header>';
 $hero=$options['hero']??null;$url=is_array($hero)?($hero['url']??''):'';$safe=cdca_article_hero_safe($hero);
 $hasHero=$safe;
 if($safe){$h.='<figure class="cdca-article-hero has-image"><img src="'.cdca_article_escape($url).'" width="1600" height="900" alt="'.cdca_article_escape($hero['alt']??'AI-generated abstract illustration.').'"></figure>';}else{$h.='<div class="cdca-article-hero is-placeholder" aria-label="Illustration placeholder"><span>Image will be added</span></div>';}
 $h.='<div class="cdca-article-grid"><div class="cdca-article-main"><section class="cdca-article-tldr" aria-label="In 30 seconds"><h2>In 30 seconds</h2><ul>';
 foreach($doc['tldr']??[] as $i=>$v){$h.='<li>'.$text($v,'/tldr/'.$i).'</li>';}$h.='</ul></section><section><h2>What happened</h2>';
 foreach($doc['what_happened']??[] as $i=>$v){$h.='<p>'.$text($v,'/what_happened/'.$i).'</p>';}$h.='</section>';
 if(!empty($doc['why_it_matters'])){$h.='<section class="cdca-article-why"><h2>Why it matters</h2>';foreach($doc['why_it_matters'] as $i=>$v){$h.='<p>'.$text($v,'/why_it_matters/'.$i).'</p>';}$h.='</section>';}
 if(!empty($doc['attack_steps'])){$h.='<section><h2>How the attack works</h2><ol class="cdca-article-steps">';foreach($doc['attack_steps'] as $i=>$step){$h.='<li><span class="cdca-article-step-label">Step '.($i+1).'</span><h3>'.$text($step['title'],'/attack_steps/'.$i.'/title').'</h3><p>'.$text($step['text'],'/attack_steps/'.$i.'/text').'</p></li>';}$h.='</ol></section>';}
 if(!empty($doc['affected_table'])){$h.='<section><h2>Who is affected</h2><div class="cdca-article-table-wrap" tabindex="0" role="region" aria-label="Affected and fixed versions"><table><thead><tr><th scope="col">Component</th><th scope="col">Vulnerable</th><th scope="col">Fixed</th></tr></thead><tbody>';foreach($doc['affected_table'] as $i=>$row){$h.='<tr>';foreach(['component','vulnerable','fixed'] as $key){$h.='<td class="cdca-article-'.$key.'">'.$text($row[$key],'/affected_table/'.$i.'/'.$key).'</td>';}$h.='</tr>';}$h.='</tbody></table></div></section>';}
 $h.='<section><h2>How to check</h2><ol class="cdca-article-checks">';foreach($doc['how_to_check']??[] as $i=>$v){$h.='<li>'.$text($v['text'],'/how_to_check/'.$i.'/text').'</li>';}$h.='</ol></section>';
 if(!empty($doc['what_to_do'])){$h.='<section><h2>What to do now</h2><ul class="cdca-article-todo">';foreach($doc['what_to_do'] as $i=>$v){$h.='<li><span class="cdca-article-checkbox" aria-hidden="true"></span><span>'.$text($v['text'],'/what_to_do/'.$i.'/text').'</span></li>';}$h.='</ul></section>';}
 $h.='<section class="cdca-article-unknowns"><h2>What we don’t know yet</h2>';foreach($doc['unknowns']??[] as $i=>$v){$h.='<p>'.$text($v,'/unknowns/'.$i).'</p>';}$h.='</section><section class="cdca-article-sources"><h2>Sources</h2><ol>';
 foreach($refs as $number=>$ref){$source=$sources[$ref['source_id']];$h.='<li id="'.$prefix.'-source-'.$number.'">';$title=cdca_article_escape($source['title']??$source['id']);$url=$source['url']??null;
  // Context is a local reference; no fake external URL. Reject credentials, non-HTTPS and controls.
  $parts=is_string($url)?parse_url($url):false;$safe=$parts&&($parts['scheme']??'')==='https'&&!isset($parts['user'])&&!isset($parts['pass'])&&!preg_match('/[\x00-\x20]/',$url);
  if($safe){$h.='<a href="'.cdca_article_escape($url).'" rel="noopener noreferrer">'.$title.'</a>';}else{$h.=$title;}
  $h.='<span> — '.cdca_article_escape($source['publisher']??'');if(($source['role']??'')==='cyberdat_context'){$p=$source['context_provenance'];$h.=' · '.cdca_article_escape($p['key'].' / record '.$p['record_revision']);}$h.='</span></li>';
 }$h.='</ol></section></div><aside class="cdca-article-sidebar" aria-label="Key facts and product context"><section class="cdca-article-facts"><h2 class="screen-reader-text">Key facts</h2><dl>';
 foreach(['cve'=>'CVE','status'=>'Status','product'=>'Product','impact'=>'Impact','fixed_in'=>'Fixed in','cwe'=>'Weakness'] as $k=>$label){$v=$doc['key_facts'][$k]??null;$h.='<div><dt>'.($k==='cwe'&&($doc['schema']??'')==='cyberdat-content-document/4'?'CWE':$label).'</dt><dd class="cdca-article-fact-'.$k.'">';
  if($k==='status'){$h.=$text($badge,'/key_facts/status');}elseif(is_array($v)){foreach($v as $i=>$x){if($i){$h.=' · ';}$h.=$text($x,'/key_facts/'.$k.'/'.$i);}if(!$v){$h.='Not supplied by the sources';}}
  elseif($v===null){$h.='Not supplied by the sources';}else{$h.=$text($v,'/key_facts/'.$k);}$h.='</dd></div>';
 }$primary=strtoupper((string)($doc['key_facts']['cve']??''));$related=[];foreach($doc['related_cve']??[] as $cve){if(is_string($cve)&&preg_match('/^CVE-[0-9]{4}-[0-9]{4,}$/iD',$cve)&&strtoupper($cve)!==$primary){$related[strtoupper($cve)]=true;}}if($related){$h.='<div><dt>Related CVE</dt><dd>'.cdca_article_escape(implode(' · ',array_keys($related))).'</dd></div>';}$h.='</dl></section><section class="cdca-article-about"><h2>About the product</h2><p>'.$text($doc['about_product']??'','/about_product').'</p></section></aside></div>';
 $cover=$doc['cover']??[];if(empty($options['reviewed'])){$h.='<details class="cdca-article-cover"><summary>Cover text · '.($hasHero?'illustration selected':'illustration not generated').'</summary><p>'.$text($cover['hook']??'','/cover/hook').'</p><ul>';foreach($cover['scene_lines']??[] as $i=>$line){$h.='<li>'.$text($line,'/cover/scene_lines/'.$i).'</li>';}$h.='</ul><p>Template: '.cdca_article_escape($cover['template_hint']??'').'</p></details>';}$h.='</article>';return $h;
}
