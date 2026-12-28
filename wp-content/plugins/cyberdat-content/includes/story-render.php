<?php
defined('ABSPATH') || exit;
require_once __DIR__.'/c2/story.php';
require_once __DIR__.'/story-page.php';
require_once __DIR__.'/page-render.php';
/** A CVE record is read from its data file; a reader gets the public page of the same record. */
function cdca_source_page($url){return is_string($url)&&preg_match('~^https://raw\.githubusercontent\.com/CVEProject/cvelistV5/main/cves/[0-9]{4}/[0-9]+xxx/(CVE-[0-9]{4}-[0-9]{4,})\.json$~D',$url,$m)===1?'https://www.cve.org/CVERecord?id='.$m[1]:$url;}
function cdca_story_display_warnings(array $warnings): array {
 $terms=CDCA_C2_Story::data('story-policy')['common_terms'];if(function_exists('current_user_can')&&current_user_can('manage_options')&&class_exists('CDCA_C2_Editorial_Data')){try{$terms=array_merge($terms,CDCA_C2_Editorial_Data::read()['terms']);}catch(Throwable $e){/* A failed read must not silently clear warning marks. */}}
 $terms=array_map([CDCA_C2_Story::class,'norm'],$terms);foreach($warnings as &$w){if(in_array(CDCA_C2_Story::norm($w['word']),$terms,true)){$w['level']='known';}}unset($w);return $warnings;
}
function cdca_story_title(array $doc,array $snapshot): string {if(CDCA_C2_Page::is($doc)){return $doc['headline'];}return in_array($doc['schema']??'',['cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8'],true)?CDCA_C2_Story::plainTitle($doc['hook'],(array)($snapshot['story_support']['facts']??[])):($doc['headline_hook']??$doc['title']??'');}
/** The parts of a paragraph: [kind, text] with text | list ("- " lines) | code (indented lines). */
function cdca_story_blocks(string $text): array {
 $out=[];foreach(explode("\n",$text) as $line){$kind=str_starts_with($line,'- ')?'list':(str_starts_with($line,'    ')?'code':'text');$line=$kind==='list'?substr($line,2):($kind==='code'?substr($line,4):$line);$n=count($out)-1;
  if($n>=0&&$out[$n][0]===$kind){$out[$n][1][]=$line;}else{$out[]=[$kind,[$line]];}}return $out;
}
/** Whose investigation the article tells, with the link to the original (c2-investigation/2); '' for every other article. */
function cdca_story_origin(array $doc): string {
 $o=$doc['investigation']??null;if(($doc['schema']??'')!=='cyberdat-content-document/7'||!is_array($o)){return '';}$p=parse_url($o['url']);if(!$p||($p['scheme']??'')!=='https'||isset($p['user'])||isset($p['pass'])||preg_match('/[\x00-\x20]/',$o['url'])){return '';}
 return '<p class="cdca-article-origin">Investigation by '.cdca_article_escape($o['publisher']).', published on '.cdca_article_escape(gmdate('j F Y',(int)strtotime($o['published_at']))).'. This article has this one source. <a href="'.cdca_article_escape($o['url']).'" rel="noopener noreferrer">Read the original report</a></p>';
}
function cdca_story_render(array $doc,array $snapshot,array $options=[]): string {
 if(CDCA_C2_Page::is($doc)){return cdca_page_render($doc,$snapshot,$options);}
 $options['warnings']=cdca_story_display_warnings($options['warnings']??[]);$support=$snapshot['story_support']??[];$facts=$support['facts']??[];if(isset($doc['covered_cves'])){$facts['cve']=$doc['covered_cves'];}$prefix='c2-story-'.substr(hash('sha256',json_encode([$options['id']??'review',$doc])),0,12);$refs=[];$sources=[];foreach($snapshot['sources']??[] as $s){$sources[$s['id']]=$s;}foreach($doc['sources']??[] as $ref){$refs[$ref['number']]=$sources[$ref['source_id']]??null;}
 $render=static function(string $text,string $field)use($facts,$prefix,$refs,$options): string {
  $pieces=preg_split('/(\{\{[a-z_]+\}\}|\[[1-9][0-9]?\])/', $text,-1,PREG_SPLIT_DELIM_CAPTURE);$html='';
  foreach($pieces as $piece){
   if(preg_match('/^\[([1-9][0-9]?)\]$/D',$piece,$m)){$n=(int)$m[1];if(isset($refs[$n])){$html=rtrim($html).'<sup class="cdca-article-citation"><a href="#'.$prefix.'-source-'.$n.'">['.$n.']</a></sup>';}continue;}
   if(preg_match('/^\{\{([a-z_]+)\}\}$/D',$piece,$m)){$value=$facts[$m[1]]??null;if($m[1]==='affected_table'){continue;}if($m[1]==='kev_date'&&is_string($value)&&preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/D',$value)){$value=gmdate('j F Y',(int)strtotime($value.' UTC'));}$html.=cdca_article_escape(is_array($value)?implode($m[1]==='fixed_versions'?', ':' · ',$value):($value??'Not supplied'));continue;}
   // Warnings never become HTML or a regex supplied by a worker.
   $words=[];foreach($options['warnings']??[] as $w){if(($w['field']??'')===$field&&($w['level']??'warn')==='warn'&&is_string($w['word']??null)){$words[]=$w['word'];}}
   if(!$words){$html.=cdca_article_escape($piece);continue;}
   $tokens=preg_split('/('.implode('|',array_map(static fn($v)=>'(?<!\w)'.preg_quote($v,'/').'(?!\w)',$words)).')/u',$piece,-1,PREG_SPLIT_DELIM_CAPTURE);foreach($tokens as $token){$escaped=cdca_article_escape($token);$html.=in_array($token,$words,true)?'<mark class="cdca-term-warning" style="background:#fff1a8;color:#352900">'.$escaped.'</mark>':$escaped;}
  }return preg_replace('/`([^`<>\n]{1,160})`/u','<code>$1</code>',$html);
 };
 // A paragraph: sentences, "- " lines as a list, indented lines as a block of commands.
 $body=static function(string $text,string $field)use($render): string {
  $h='';$blocks=cdca_story_blocks($text);$end=count($blocks)-1;
  // a mark behind the last command belongs to the text above it: a copied command stays a command
  if($end>0&&$blocks[$end][0]==='code'&&preg_match('/^(.*?)((?:\s*\[[1-9][0-9]?\])+)$/sD',$blocks[$end][1][count($blocks[$end][1])-1],$m)){$blocks[$end][1][count($blocks[$end][1])-1]=rtrim($m[1]);for($i=$end-1;$i>=0;$i--){if($blocks[$i][0]!=='code'){$blocks[$i][1][count($blocks[$i][1])-1].=$m[2];break;}}}
  foreach($blocks as [$kind,$lines]){$lines=array_map(static fn($l)=>preg_replace('/\\\\\[([1-9][0-9]?)\\\\\]/','[$1]',$render($l,$field)),$lines);
   $h.=$kind==='list'?'<ul class="cdca-story-steps"><li>'.implode('</li><li>',$lines).'</li></ul>':($kind==='code'?'<pre class="cdca-story-code" tabindex="0">'.implode("\n",$lines).'</pre>':'<p>'.implode("\n",$lines).'</p>');}return $h;
 };
 $origin=cdca_story_origin($doc);$kev=cdca_story_has_kev($snapshot);$approved=!empty($options['reviewed'])||!empty($options['editor_approved']);
 $read=0;foreach(['what_it_is','what_happened','how_attack_works','what_this_means','what_to_do','unknowns'] as $s){$paras=$doc[$s]??[];foreach(isset($paras['text'])?[$paras]:$paras as $p){$read+=count(preg_split('/\s+/u',trim($p['text'])));}}
 $h='<article id="'.$prefix.'" class="cdca-article cdca-story" translate="no"><header class="cdca-article-heading"><div class="cdca-article-meta"><span class="cdca-article-badge'.($kev||$origin!==''?' is-exploited':'').'">'.($kev?'Actively exploited':($origin!==''?'Attack investigation':'Reported vulnerability')).'</span><span>Cybersecurity News · '.max(1,(int)ceil($read/200)).' min read</span></div><h1>'.cdca_article_escape(cdca_story_title($doc,$snapshot)).'</h1>';
 $dek=$origin===''?cdca_story_dek($doc,$snapshot,$facts):'';$h.=$dek!==''?'<p class="cdca-article-dek">'.cdca_article_escape($dek).'</p>':$origin;
 $day=is_string($options['date']??null)?trim($options['date']):'';$h.='<p class="cdca-article-review">CyberDat Editorial · '.($approved?'Reviewed by a human editor':'AI-assisted draft — not reviewed').($day!==''?' · '.cdca_article_escape($day):'').'</p></header>';
 $hero=$options['hero']??null;
 if(cdca_article_hero_safe($hero)){$h.='<figure class="cdca-article-hero has-image"><img src="'.cdca_article_escape($hero['url']).'" width="1600" height="900" alt="'.cdca_article_escape($hero['alt']??'AI-generated illustration').'"><figcaption>Illustration: AI-generated</figcaption></figure>';}else{$h.='<div class="cdca-article-hero is-placeholder"><span>Image will be added</span></div>';}
 $h.='<div class="cdca-article-grid"><div class="cdca-article-main">';
 if($origin!==''&&!$approved){$o=$doc['investigation'];$h.='<p class="cdca-article-review"><strong>One attack</strong>: '.cdca_article_escape($o['attack']['name'].'. Attackers: '.$o['attack']['who'].'. Hit or targeted: '.$o['attack']['whom'].'.').($o['left_out']?' <strong>Left out</strong>: '.cdca_article_escape(implode('; ',$o['left_out'])).'.':'').'</p>';}
 if(in_array('SHORT_ON_FACTS',$doc['flags']??[],true)&&!$approved){$h.='<p class="cdca-article-review"><strong>SHORT_ON_FACTS</strong>: the official sources do not hold enough checked facts for a full article. Nothing was added to fill it.</p>';}
 $short=cdca_story_short($doc,$snapshot,$facts);if($short){$h.='<section class="cdca-article-tldr"><h2>In 30 seconds</h2><ul><li>'.implode('</li><li>',array_map('cdca_article_escape',$short)).'</li></ul></section>';}
 $plain=static function(string $key,array $paras)use($body): string {$h='';foreach($paras as $i=>$p){$h.='<div class="cdca-story-paragraph">'.$body($p['text'],'/'.$key.'/'.$i.'/text').'</div>';}return $h;};
 foreach(['what_it_is'=>'What it is','what_happened'=>'What happened'] as $key=>$label){if(!empty($doc[$key])){$h.='<section><h2>'.$label.'</h2>'.$plain($key,$doc[$key]).'</section>';}}
 if(!empty($doc['how_attack_works'])){
  $h.='<section><h2>How the attack works</h2>';$cards=array_filter($doc['how_attack_works'],static fn($p)=>isset($p['title']));
  if($cards){$h.='<ol class="cdca-article-steps">';foreach($cards as $i=>$p){$h.='<li><span class="cdca-article-step-label">Step '.($i+1).'</span><h3>'.$render($p['title'],'/how_attack_works/'.$i.'/title').'</h3><p>'.$render($p['text'],'/how_attack_works/'.$i.'/text').'</p></li>';}$h.='</ol>';}
  $h.=$plain('how_attack_works',array_diff_key($doc['how_attack_works'],$cards));
  if(!$cards&&isset($doc['attack_result'])){$h.='<div class="cdca-article-gain"><h3>What the attacker gets</h3><p>'.$render($doc['attack_result'],'/attack_result').'</p></div>';}$h.='</section>';}
 $means=$doc['what_this_means']??[];if($means){$h.='<section><h2>What this means</h2>'.(isset($means['text'])?'<div class="cdca-story-paragraph">'.$body($means['text'],'/what_this_means/text').'</div>':$plain('what_this_means',$means)).'</section>';}
 [$rows,$cite]=cdca_story_table($doc,$facts);
 if($rows){$h.='<section><h2>Who is affected</h2><div class="cdca-article-table-wrap" role="region" aria-label="Affected and fixed versions" tabindex="0"><table><thead><tr><th>Component</th><th>Vulnerable</th><th>Fixed</th></tr></thead><tbody>';foreach($rows as $row){$h.='<tr>';foreach(['component','vulnerable','fixed'] as $k){$h.='<td class="cdca-article-'.$k.'">'.cdca_article_escape($row[$k]).'</td>';}$h.='</tr>';}
  $vendor=(string)($snapshot['scope']['target']['vendor']??'');$h.='</tbody></table></div>'.($cite!==''?'<p class="cdca-article-note">Source: '.cdca_article_escape($vendor!==''?$vendor:'see below').$render($cite,'').'</p>':'').'</section>';}
 $done='';$other='';$todo=$doc['what_to_do']??[];
 foreach($todo as $i=>$p){$field='/what_to_do/'.$i.'/text';$text=trim(preg_replace('/\n?\{\{affected_table\}\}/','',$p['text']));if(cdca_story_plain($text,$facts)===''){continue;}
  if(cdca_story_remark($p)){$other.='<div class="cdca-story-paragraph">'.$body($text,$field).'</div>';continue;}
  // an investigation gives its advice sentence by sentence
  $items=$origin!==''?preg_split('/(?<=[.!?])\s+(?=[A-Z“])/u',$text):[$text];foreach($items as $item){$done.='<li><span class="cdca-article-checkbox" aria-hidden="true"></span><div>'.$body($item,$field).'</div></li>';}}
 if($done.$other!==''){$h.='<section><h2>What to do</h2>'.($done!==''?'<ul class="cdca-article-todo">'.$done.'</ul>':'').($other!==''?'<div class="cdca-article-remarks">'.$other.'</div>':'').'</section>';}
 if(!empty($doc['unknowns'])){$h.='<section class="cdca-article-unknowns"><h2>'.cdca_article_escape("What we don't know").'</h2>'.$plain('unknowns',$doc['unknowns']).'</section>';}
 $h.='<section class="cdca-article-sources"><h2>Sources</h2><ol>';foreach($refs as $n=>$s){if(!$s){continue;}$url=cdca_source_page($s['url']??'');$p=is_string($url)?parse_url($url):false;$title=cdca_article_escape((($s['role']??'')==='cyberdat_context'&&stripos((string)($s['title']??''),'approved product context')===false?'Approved product context — ':'').(($s['role']??'')==='vendor_advisory'?cdca_source_title($s):($s['title']??$s['id'])));$safe=$p&&($p['scheme']??'')==='https'&&!isset($p['user'])&&!isset($p['pass'])&&!preg_match('/[\x00-\x20]/',$url);$note=cdca_story_source_note($s,$facts,$doc,$snapshot);$h.='<li id="'.$prefix.'-source-'.$n.'">'.($safe?'<a href="'.cdca_article_escape($url).'" rel="noopener noreferrer">'.$title.'</a>':$title).($note!==''?'<span> — '.cdca_article_escape($note).'</span>':'').'</li>';}$h.='</ol></section></div>';
 $side='';foreach(cdca_story_key_facts($doc,$snapshot,$facts) as $label=>$value){$side.='<div><dt>'.$label.'</dt><dd class="cdca-article-fact-'.strtolower(str_replace(' ','_',$label)).'">'.cdca_article_escape($value).'</dd></div>';}
 $about=[];foreach($sources as $source){if(($source['role']??'')!=='cyberdat_context'){continue;}foreach($source['fragments']??[] as $fragment){if(($source['context_provenance']['field_map'][$fragment['id']]??'')==='about'){$about[]=$fragment['text'];}}}
 if($side!==''||$about){$h.='<aside class="cdca-article-sidebar" aria-label="Key facts and product context">'.($side!==''?'<section class="cdca-article-facts"><h2 class="screen-reader-text">Key facts</h2><dl>'.$side.'</dl></section>':'');
  if($about){$h.='<section class="cdca-article-about"><h2>About '.cdca_article_escape($support['product']??'the product').'</h2>';foreach(array_unique($about) as $text){$h.='<p>'.cdca_article_escape($text).'</p>';}$h.='</section>';}$h.='</aside>';}
 return $h.'</div></article>';
}
function cdca_story_cover_document(array $doc,array $snapshot): array {
 if(!in_array($doc['schema']??'',['cyberdat-content-document/5','cyberdat-content-document/6','cyberdat-content-document/7','cyberdat-content-document/8'],true)){return $doc;}
 if(CDCA_C2_Page::is($doc)){return cdca_page_cover($doc,$snapshot);}
 if($doc['schema']==='cyberdat-content-document/7'){/* No CVE, no fixed release, no vendor logo: the picture names whose investigation it is. */$view=$doc;$view['_story_profile']=true;$view['schema']='cyberdat-content-document/4';$view['headline_hook']=cdca_story_title($doc,$snapshot);$view['dek']=$view['headline_hook'];$view['key_facts']=['cve'=>null,'product'=>'Investigation by '.$doc['investigation']['publisher'],'fixed_in'=>[],'cwe'=>[],'status'=>'reported','impact'=>''];$view['affected_table']=[];$view['how_to_check']=[];$view['related_cve']=[];return $view;}
 $s=$snapshot['story_support'];$facts=$s['facts'];$fixed=[];foreach($facts['affected_table']??[] as $row){$fixed[]=$row['fixed'];}
 $view=$doc;$view['_story_profile']=true;$view['schema']='cyberdat-content-document/4';$view['headline_hook']=cdca_story_title($doc,$snapshot);$view['dek']=$view['headline_hook'];$view['key_facts']=['cve'=>$facts['cve'],'product'=>$s['product'],'fixed_in'=>array_values(array_unique($fixed)),'cwe'=>$facts['cwe'],'status'=>array_filter($snapshot['sources'],static fn($src)=>$src['role']==='cisa_kev')?'known_exploited':'reported','impact'=>implode(' / ',$s['attack_types'])];$view['affected_table']=$facts['affected_table']??[];$view['how_to_check']=[];$view['related_cve']=[$facts['cve']];return $view;
}
