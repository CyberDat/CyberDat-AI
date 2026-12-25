<?php
defined('ABSPATH') || exit;
require_once __DIR__.'/c2/story.php';
/** A CVE record is read from its data file; a reader gets the public page of the same record. */
function cdca_source_page($url){return is_string($url)&&preg_match('~^https://raw\.githubusercontent\.com/CVEProject/cvelistV5/main/cves/[0-9]{4}/[0-9]+xxx/(CVE-[0-9]{4}-[0-9]{4,})\.json$~D',$url,$m)===1?'https://www.cve.org/CVERecord?id='.$m[1]:$url;}
function cdca_story_display_warnings(array $warnings): array {
 $terms=CDCA_C2_Story::data('story-policy')['common_terms'];if(function_exists('current_user_can')&&current_user_can('manage_options')&&class_exists('CDCA_C2_Editorial_Data')){try{$terms=array_merge($terms,CDCA_C2_Editorial_Data::read()['terms']);}catch(Throwable $e){/* A failed read must not silently clear warning marks. */}}
 $terms=array_map([CDCA_C2_Story::class,'norm'],$terms);foreach($warnings as &$w){if(in_array(CDCA_C2_Story::norm($w['word']),$terms,true)){$w['level']='known';}}unset($w);return $warnings;
}
function cdca_story_title(array $doc,array $snapshot): string {return in_array($doc['schema']??'',['cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7'],true)?CDCA_C2_Story::plainTitle($doc['hook'],(array)($snapshot['story_support']['facts']??[])):($doc['headline_hook']??$doc['title']??'');}
/** The parts of a paragraph: [kind, text] with text | list ("- " lines) | code (indented lines). */
function cdca_story_blocks(string $text): array {
 $out=[];foreach(explode("\n",$text) as $line){$kind=str_starts_with($line,'- ')?'list':(str_starts_with($line,'    ')?'code':'text');$line=$kind==='list'?substr($line,2):($kind==='code'?substr($line,4):$line);$n=count($out)-1;
  if($n>=0&&$out[$n][0]===$kind){$out[$n][1][]=$line;}else{$out[]=[$kind,[$line]];}}return $out;
}
/** Whose investigation the article tells, with the link to the original (c2-investigation/1); '' for every other article. */
function cdca_story_origin(array $doc): string {
 $o=$doc['investigation']??null;if(($doc['schema']??'')!=='cyberdat-content-document/7'||!is_array($o)){return '';}$p=parse_url($o['url']);if(!$p||($p['scheme']??'')!=='https'||isset($p['user'])||isset($p['pass'])||preg_match('/[\x00-\x20]/',$o['url'])){return '';}
 return '<p class="cdca-article-origin">Investigation by '.cdca_article_escape($o['publisher']).', published on '.cdca_article_escape(gmdate('j F Y',(int)strtotime($o['published_at']))).'. This article has this one source. <a href="'.cdca_article_escape($o['url']).'" rel="noopener noreferrer">Read the original report</a></p>';
}
function cdca_story_render(array $doc,array $snapshot,array $options=[]): string {
 $options['warnings']=cdca_story_display_warnings($options['warnings']??[]);$support=$snapshot['story_support']??[];$facts=$support['facts']??[];if(isset($doc['covered_cves'])){$facts['cve']=$doc['covered_cves'];}$prefix='c2-story-'.substr(hash('sha256',json_encode([$options['id']??'review',$doc])),0,12);$refs=[];$sources=[];foreach($snapshot['sources']??[] as $s){$sources[$s['id']]=$s;}foreach($doc['sources']??[] as $ref){$refs[$ref['number']]=$sources[$ref['source_id']]??null;}
 $render=static function(string $text,string $field)use($facts,$prefix,$refs,$options): string {
  $pieces=preg_split('/(\{\{[a-z_]+\}\}|\[[1-9][0-9]?\])/', $text,-1,PREG_SPLIT_DELIM_CAPTURE);$html='';
  foreach($pieces as $piece){
   if(preg_match('/^\[([1-9][0-9]?)\]$/D',$piece,$m)){$n=(int)$m[1];if(isset($refs[$n])){$html.='<sup class="cdca-article-citation"><a href="#'.$prefix.'-source-'.$n.'">['.$n.']</a></sup>';}continue;}
   if(preg_match('/^\{\{([a-z_]+)\}\}$/D',$piece,$m)){$value=$facts[$m[1]]??null;if($m[1]==='kev_date'&&is_string($value)&&preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/D',$value)){$value=gmdate('j F Y',(int)strtotime($value.' UTC'));}if($m[1]==='affected_table'&&is_array($value)){$html.='<div class="cdca-article-table-wrap"><table><thead><tr><th>Component</th><th>Vulnerable</th><th>Fixed</th></tr></thead><tbody>';foreach($value as $row){$html.='<tr>';foreach(['component','vulnerable','fixed'] as $k){$html.='<td class="cdca-article-'.$k.'">'.cdca_article_escape($row[$k]).'</td>';}$html.='</tr>';}$html.='</tbody></table></div>';}else{$html.=cdca_article_escape(is_array($value)?implode($m[1]==='fixed_versions'?', ':' · ',$value):($value??'Not supplied'));}continue;}
   // Warnings never become HTML or a regex supplied by a worker.
   $words=[];foreach($options['warnings']??[] as $w){if(($w['field']??'')===$field&&($w['level']??'warn')==='warn'&&is_string($w['word']??null)){$words[]=$w['word'];}}
   if(!$words){$html.=cdca_article_escape($piece);continue;}
   $tokens=preg_split('/('.implode('|',array_map(static fn($v)=>'(?<!\w)'.preg_quote($v,'/').'(?!\w)',$words)).')/u',$piece,-1,PREG_SPLIT_DELIM_CAPTURE);foreach($tokens as $token){$escaped=cdca_article_escape($token);$html.=in_array($token,$words,true)?'<mark class="cdca-term-warning" style="background:#fff1a8;color:#352900">'.$escaped.'</mark>':$escaped;}
  }return $html;
 };
 $origin=cdca_story_origin($doc);$kev=(bool)array_filter($snapshot['sources']??[],static fn($source)=>($source['role']??'')==='cisa_kev');
 $h='<article id="'.$prefix.'" class="cdca-article" translate="no"><header class="cdca-article-heading"><div class="cdca-article-meta"><span class="cdca-article-badge'.($kev?' is-exploited':'').'">'.($kev?'Known exploited · CISA KEV':($origin!==''?'Vendor investigation':'Reported vulnerability')).'</span><span>Cybersecurity News</span></div><h1>'.cdca_article_escape(cdca_story_title($doc,$snapshot)).'</h1>'.(!empty($options['reviewed'])?'':'<p class="cdca-article-review">'.(!empty($options['editor_approved'])?'reviewed by editor':'AI-assisted draft — not reviewed').'</p>').$origin.'</header>';
 $hero=$options['hero']??null;
 if(cdca_article_hero_safe($hero)){$h.='<figure class="cdca-article-hero has-image"><img src="'.cdca_article_escape($hero['url']).'" width="1600" height="900" alt="'.cdca_article_escape($hero['alt']??'AI-generated illustration').'"><figcaption>Illustration: AI-generated</figcaption></figure>';}else{$h.='<div class="cdca-article-hero is-placeholder"><span>Image will be added</span></div>';}
 $h.='<div class="cdca-article-grid"><div class="cdca-article-main">';$labels=['what_it_is'=>'What it is','what_happened'=>'What happened','how_attack_works'=>'How the attack works','what_this_means'=>'What this means','what_to_do'=>'What to do','unknowns'=>"What we don't know"];
 if(in_array('SHORT_ON_FACTS',$doc['flags']??[],true)&&empty($options['reviewed'])){$h.='<p class="cdca-article-review"><strong>SHORT_ON_FACTS</strong>: the official sources do not hold enough checked facts for a full article. Nothing was added to fill it.</p>';}
 foreach($labels as $key=>$label){$one=$key==='what_this_means'&&isset($doc[$key]['text']);$paras=$one?[$doc[$key]]:($doc[$key]??[]);if(!$paras){continue;}$h.='<section'.($key==='unknowns'?' class="cdca-article-unknowns"':'').'><h2>'.cdca_article_escape($label).'</h2>';foreach($paras as $i=>$para){$field='/'.$key.($one?'':'/'.$i).'/text';$h.='<div class="cdca-story-paragraph" style="overflow-wrap:anywhere">';
   foreach(cdca_story_blocks($para['text']) as [$kind,$lines]){$lines=array_map(static fn($l)=>preg_replace('/\\\\\[([1-9][0-9]?)\\\\\]/','[$1]',$render($l,$field)),$lines);
    $h.=$kind==='list'?'<ul class="cdca-story-steps"><li>'.implode('</li><li>',$lines).'</li></ul>':($kind==='code'?'<pre class="cdca-story-code">'.implode("\n",$lines).'</pre>':'<div style="white-space:pre-wrap">'.implode("\n",$lines).'</div>');}$h.='</div>';}$h.='</section>';}
 $h.='<section class="cdca-article-sources"><h2>Sources</h2><ol>';foreach($refs as $n=>$s){if(!$s){continue;}$url=cdca_source_page($s['url']??'');$p=is_string($url)?parse_url($url):false;$title=cdca_article_escape((($s['role']??'')==='cyberdat_context'?'Approved product context — ':'').($s['title']??$s['id']));$safe=$p&&($p['scheme']??'')==='https'&&!isset($p['user'])&&!isset($p['pass'])&&!preg_match('/[\x00-\x20]/',$url);$h.='<li id="'.$prefix.'-source-'.$n.'">'.($safe?'<a href="'.cdca_article_escape($url).'" rel="noopener noreferrer">'.$title.'</a>':$title).'</li>';}$h.='</ol></section></div><aside class="cdca-article-sidebar" aria-label="Key facts and product context"><section class="cdca-article-facts"><h2 class="screen-reader-text">Key facts</h2><dl>';
 foreach(['cve'=>'CVE','cwe'=>'CWE','cvss'=>'CVSS','fixed_versions'=>'Fixed in'] as $key=>$label){$value=$facts[$key]??null;if($value===null||$value===[]||$value===''){continue;}$h.='<div><dt>'.$label.'</dt><dd>'.cdca_article_escape(is_array($value)?implode(' · ',$value):$value).'</dd></div>';}
 if($origin!==''){$o=$doc['investigation'];$h.='<div><dt>Investigation by</dt><dd>'.cdca_article_escape($o['publisher']).'</dd></div><div><dt>Published</dt><dd>'.cdca_article_escape(gmdate('j F Y',(int)strtotime($o['published_at']))).'</dd></div><div><dt>Events</dt><dd>'.cdca_article_escape(ucfirst(preg_replace('/^(?:of|from) /','',$o['event']))).'</dd></div></dl></section>';}
 else{$h.='<div><dt>Product</dt><dd>'.cdca_article_escape($support['product']??'').'</dd></div></dl></section>';}
 $about=[];foreach($sources as $source){if(($source['role']??'')!=='cyberdat_context'){continue;}foreach($source['fragments']??[] as $fragment){if(($source['context_provenance']['field_map'][$fragment['id']]??'')==='about'){$about[]=$fragment['text'];}}}
 if($about){$h.='<section class="cdca-article-about"><h2>About the product</h2>';foreach(array_unique($about) as $text){$h.='<p>'.cdca_article_escape($text).'</p>';}$h.='</section>';}
 $h.='</aside></div></article>';return $h;
}
function cdca_story_cover_document(array $doc,array $snapshot): array {
 if(!in_array($doc['schema']??'',['cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7'],true)){return $doc;}
 if($doc['schema']==='cyberdat-content-document/7'){/* No CVE, no fixed release, no vendor logo: the picture names whose investigation it is. */$view=$doc;$view['_story_profile']=true;$view['schema']='cyberdat-content-document/4';$view['headline_hook']=cdca_story_title($doc,$snapshot);$view['dek']=$view['headline_hook'];$view['key_facts']=['cve'=>null,'product'=>'Investigation by '.$doc['investigation']['publisher'],'fixed_in'=>[],'cwe'=>[],'status'=>'reported','impact'=>''];$view['affected_table']=[];$view['how_to_check']=[];$view['related_cve']=[];return $view;}
 $s=$snapshot['story_support'];$facts=$s['facts'];$fixed=[];foreach($facts['affected_table']??[] as $row){$fixed[]=$row['fixed'];}
 $view=$doc;$view['_story_profile']=true;$view['schema']='cyberdat-content-document/4';$view['headline_hook']=cdca_story_title($doc,$snapshot);$view['dek']=$view['headline_hook'];$view['key_facts']=['cve'=>$facts['cve'],'product'=>$s['product'],'fixed_in'=>array_values(array_unique($fixed)),'cwe'=>$facts['cwe'],'status'=>array_filter($snapshot['sources'],static fn($src)=>$src['role']==='cisa_kev')?'known_exploited':'reported','impact'=>implode(' / ',$s['attack_types'])];$view['affected_table']=$facts['affected_table']??[];$view['how_to_check']=[];$view['related_cve']=[$facts['cve']];return $view;
}
