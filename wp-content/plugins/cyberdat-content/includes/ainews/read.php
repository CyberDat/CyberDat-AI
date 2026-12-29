<?php
/**
 * From the answer of a source to news and plain text. Pure functions: no HTTP, no database, no model. The text keeps headings ("## "),
 * list lines ("- ") and rows of tables ("| a | b |"): prices and sizes stand in tables.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_AI_Read {
 private const SKIP=['script','style','noscript','svg','nav','footer','form','button','aside','template','iframe','select','video','audio','figure','picture','img','input','textarea','dialog','head'];
 private const BLOCK=['p','li','blockquote','ul','ol','table','div','section','article','main','header','h1','h2','h3','h4','h5','h6','pre','dl','dt','dd','tr','td','th','tbody','thead','details','summary','body','html','figure'];
 private const NOISE='/(?:^|[\s_-])(?:nav|navigation|menu|footer|sidebar|breadcrumbs?|related|share|sharing|social|cookies?|newsletter|subscribe|comments?|replies|reply|pagination|toc|table-of-contents|byline|author-bio|skip-link|visually-hidden|sr-only|modal|popup|banner|promo)(?:$|[\s_-])/i';
 private const STOP='/^(?:related\b|read (?:next|more)|more (?:from|stories|news|like)|about the authors?|share (?:this|on)|(?:\d+ )?comments?\b|(?:\d+ )?replies\b|further reading|keep reading|you (?:may|might) also like|recommended|latest (?:news|posts|from)|explore more|acknowledge?ments\b|references\b|bibliography|footnotes|about (?:amd|nist|meta|mistral ai)$|contacts?$|media contacts?|press contacts?|forward-looking|cautionary statement|published \p{L}+ \d|version \d+\.\d+$|updated (?:dec|jan|nov))/iu';
 public static function flat(string $s): string {return trim(preg_replace('/[\s\x{00A0}\x{200B}\x{2060}\x{FEFF}\x{00AD}]+/u',' ',$s)??'');}
 private static function dom(string $html): DOMDocument {
  $old=libxml_use_internal_errors(true);try{$d=new DOMDocument();$ok=$d->loadHTML('<?xml encoding="UTF-8">'.$html,LIBXML_NONET|LIBXML_COMPACT|LIBXML_PARSEHUGE);}finally{libxml_clear_errors();libxml_use_internal_errors($old);}cdca_need($ok,'ai_page');
  foreach(['script','style','noscript','template','svg'] as $n){$x=$d->getElementsByTagName($n);while($x->length){$x->item(0)->parentNode->removeChild($x->item(0));}}return $d;
 }
 private static function time(string $s): int {$s=trim($s);return $s===''?0:max(0,(int)strtotime($s));}

 // ---- what a source lists
 /** @return list<array{url:string,title:string,published:int,lead:string,text:string}> text only when the list itself carries the whole news */
 public static function entries(array $source,string $body): array {
  $out=match($source['kind']){'feed'=>self::feed($source,$body),'list'=>self::links($source,$body),'changelog'=>self::changelog($source,$body),'github'=>self::releases($source,$body),'hf_models'=>self::models($source,$body),default=>throw new CDCA_Error('ai_source_kind')};
  if($source['only']!==''){$out=array_values(array_filter($out,static fn($e)=>preg_match('~'.$source['only'].'~i',$e['title'].' '.$e['lead'].' '.$e['text'])===1));}
  $seen=[];return array_values(array_filter($out,static function($e)use(&$seen){$new=!isset($seen[$e['url']]);$seen[$e['url']]=true;return $new;}));
 }
 private static function feed(array $s,string $xml): array {
  cdca_need(!preg_match('/<!DOCTYPE|<!ENTITY/i',substr($xml,0,4096)),'ai_feed');
  $old=libxml_use_internal_errors(true);try{$d=new DOMDocument();$ok=$d->loadXML($xml,LIBXML_NONET|LIBXML_NOCDATA|LIBXML_COMPACT|LIBXML_PARSEHUGE);}finally{libxml_clear_errors();libxml_use_internal_errors($old);}cdca_need($ok,'ai_feed');$out=[];
  $get=static function(DOMElement $e,array $names): string {foreach($names as $n){foreach($e->childNodes as $c){if($c instanceof DOMElement&&$c->nodeName===$n&&trim($c->textContent)!==''){return trim($c->textContent);}}}return '';};
  foreach(['item','entry'] as $name){foreach($d->getElementsByTagName($name) as $e){
   $url=$get($e,['link']);if($url===''){foreach($e->childNodes as $c){if($c instanceof DOMElement&&$c->nodeName==='link'&&in_array($c->getAttribute('rel'),['','alternate'],true)){$url=$c->getAttribute('href');break;}}}
   $title=self::flat(html_entity_decode(strip_tags($get($e,['title'])),ENT_QUOTES|ENT_HTML5,'UTF-8'));$time=self::time($get($e,['pubDate','published','dc:date','updated']));$html=$get($e,['content:encoded','content','description','summary']);
   if($s['role']==='note'){$url=explode('#',$url,2)[0];}else{$url=explode('#',explode('?',$url,2)[0],2)[0];}if($title===''||!$time||!str_starts_with($url,'https://')){continue;}
   $text=$html===''?'':self::fragment($html);$lead=self::flat(preg_replace('/^(?:#+|-|\|) ?/m','',$text));
   if(mb_strlen($title)<24&&self::day($title)){$title=$s['name'].', '.gmdate('j F Y',$time).($lead===''?'':': '.self::cut($lead,170));}      // notes that have only their day as a title
   // The notes of a day have one address for all days: the day makes it one entry.
   $out[]=['url'=>$s['role']==='note'?$url.'#'.gmdate('Y-m-d',$time):$url,'title'=>mb_substr($title,0,300),'published'=>$time,'lead'=>$lead,'text'=>$s['text']==='feed'?$text:''];
  }}
  return $s['text']==='feed'?$out:array_values(array_filter($out,static fn($e)=>CDCA_AI_Sources::allows($e['url'],$s)));
 }
 /** The links of a news page in their order; date and title come from the page of the news. */
 private static function links(array $s,string $html): array {
  $base='https://'.parse_url($s['url'],PHP_URL_HOST);$out=[];
  foreach(self::dom($html)->getElementsByTagName('a') as $a){
   $u=explode('#',explode('?',trim($a->getAttribute('href')),2)[0],2)[0];if(str_starts_with($u,'/')&&!str_starts_with($u,'//')){$u=$base.$u;}
   if(!CDCA_AI_Sources::allows($u,$s)||preg_match('~/(?:category|tag|author|topics?|page|product|content-type|audience)/~',$u)){continue;}
   $out[$u]??=['url'=>$u,'title'=>'','published'=>preg_match('~/(20\d\d-\d\d-\d\d)-~',$u,$m)?self::time($m[1]):0,'lead'=>'','text'=>''];if(!$out[$u]['published']){$out[$u]['published']=self::near($a,$u,$s);}$t=self::flat($a->textContent);if(mb_strlen($t)>mb_strlen($out[$u]['title'])&&mb_strlen($t)<=300){$out[$u]['title']=$t;}
  }
  return array_slice(array_values($out),0,25);
 }
 /** The date on the card of a link: the smallest box around it that names a day and holds no other news. */
 private static function near(DOMElement $a,string $url,array $s): int {
  for($n=$a,$i=0;$n instanceof DOMElement&&$i<6;$n=$n->parentNode,++$i){
   if($i){$base='https://'.parse_url($s['url'],PHP_URL_HOST);foreach($n->getElementsByTagName('a') as $x){$h=trim($x->getAttribute('href'));$h=str_starts_with($h,'/')?$base.$h:$h;if($h!==$url&&CDCA_AI_Sources::allows($h,$s)){return 0;}}}
   foreach($n->getElementsByTagName('time') as $t){$v=self::time($t->getAttribute('datetime')?:self::flat($t->textContent));if($v){return $v;}}
   $v=self::day($n->textContent);if($v){return $v;}}
  return 0;
 }
 private static function day(string $text): int {return preg_match('/((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? \d{1,2},? 20\d\d|(?<!\d)\d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* 20\d\d|20\d\d-\d\d-\d\d)(?!\d)/',self::flat($text),$m)?self::time(str_replace('.','',$m[1])):0;}
 /** One page with a heading for each day: every day is one entry. */
 private static function changelog(array $s,string $html): array {
  $out=[];$at=null;
  // A page built by a script carries its list as Markdown inside; then that text is read.
  $plain=preg_match('/^## +(?:January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2}, 20\d\d.*/ms',$html,$m)?preg_replace('/ ?\{#[\w-]+\}/','',self::markdown(mb_substr(html_entity_decode(preg_split('~</script>|</pre>~i',$m[0])[0],ENT_QUOTES|ENT_HTML5,'UTF-8'),0,60000))):self::page($html,'',60000)['text'];
  foreach(explode("\n",$plain) as $line){
   if(preg_match('/^(?:## )?(.{6,40})$/u',$line,$m)){$day=preg_match('/^(?:(?:mon|tues|wednes|thurs|fri|satur|sun)day,? )?((?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\p{L}* \d{1,2},? 20\d\d|\d{1,2} \p{L}+ 20\d\d|20\d\d-\d\d-\d\d)$/iu',trim($m[1]),$x)?self::time($x[1]):0;if($day){$at=$day;$out[$at]=[];continue;}if(str_starts_with($line,'## ')&&preg_match('/20\d\d/',$m[1])){$at=null;continue;}}
   if($at!==null){$out[$at][]=$line;}}
  $list=[];foreach($out as $day=>$lines){$text=trim(implode("\n",$lines));if($text===''){continue;}$lead=self::flat(preg_replace('/^(?:#+|-|\|) ?/m','',$text));$list[]=['url'=>$s['url'].'#'.gmdate('Y-m-d',$day),'title'=>$s['name'].', '.gmdate('j F Y',$day).': '.self::cut($lead,170),'published'=>$day,'lead'=>$lead,'text'=>$text];}
  return array_slice($list,0,10);
 }
 private static function releases(array $s,string $json): array {
  $out=[];$rows=json_decode($json,true,64,JSON_THROW_ON_ERROR);cdca_need(is_array($rows)&&array_is_list($rows),'ai_feed');
  foreach($rows as $r){if(!empty($r['draft'])||!empty($r['prerelease'])){continue;}$tag=(string)($r['tag_name']??'');
   // A larger version ends with .0: x.y.0 or x.0. Everything smaller is no news.
   if($s['versions']==='minor'&&!preg_match('/^v?\d+\.\d+(?:\.0)?$/D',$tag)){continue;}
   $text=self::markdown((string)($r['body']??''));$url=(string)($r['html_url']??'');if(!CDCA_AI_Sources::allows($url,$s)){continue;}
   $out[]=['url'=>$url,'title'=>$s['publisher'].' '.($s['publisher']==='MITRE'?'ATLAS ':'').ltrim($tag,'v'),'published'=>self::time((string)($r['published_at']??'')),'lead'=>self::flat(preg_replace('/^(?:#+|-|\|) ?/m','',$text)),'text'=>$text];}
  return $out;
 }
 /** Quantized copies and test uploads are no news of their own: only the first name of a family of one day. */
 private static function models(array $s,string $json): array {
  $out=[];$rows=json_decode($json,true,64,JSON_THROW_ON_ERROR);cdca_need(is_array($rows)&&array_is_list($rows),'ai_feed');
  foreach($rows as $r){$id=(string)($r['id']??$r['modelId']??'');if(!preg_match('~^[\w.-]+/[\w.-]+$~D',$id)||preg_match('/(?:-(?:GPTQ|AWQ|GGUF|FP8|FP4|NVFP4|MLX|Int4|Int8|bnb|8bit|4bit)|-Base)(?:-|$)/i',$id)){continue;}
   $out[]=['url'=>'https://huggingface.co/'.$id,'title'=>str_replace('/',': ',$id),'published'=>self::time((string)($r['createdAt']??'')),'lead'=>'','text'=>''];}
  return $out;
 }
 /** Where the text of an entry is read: a model has its card, everything else its own page. */
 public static function address(array $s,string $url): string {return $s['kind']==='hf_models'?$url.'/raw/main/README.md':$url;}
 public static function cut(string $s,int $most): string {if(mb_strlen($s)<=$most){return $s;}$p=mb_substr($s,0,$most+1);$i=mb_strrpos($p,' ');return rtrim(mb_substr($p,0,$i?:$most),' ,;:-').' …';}

 // ---- the text of a page
 public static function markdown(string $md): string {
  $md=preg_replace(['/\A---\r?\n.*?\r?\n---\r?\n/s','/<!--.*?-->/s','/<(?:img|br|hr|div|\/div|p|\/p|a|\/a|sup|\/sup|details|\/details|summary|\/summary|source|picture|\/picture|video|\/video|h\d|\/h\d|b|\/b|strong|\/strong|center|\/center)\b[^>]*>/i','/!\[[^\]]*\]\([^)]*\)/','/\[([^\]]+)\]\([^)]*\)/','/(?<!\w)(\*\*|__)(.+?)\1/u','/https?:\/\/github\.com\/\S+\/pull\/\d+/'],['','',' ','','$1','$2',''],$md)??'';$out=[];$code=false;$gap=true;
  foreach(preg_split('/\r\n|\r|\n/',$md) as $line){if(preg_match('/^\s*```/',$line)){$code=!$code;continue;}if($code||preg_match('/^\s*\|?[\s:|-]+\|?\s*$/',$line)&&str_contains($line,'-')){continue;}$t=self::flat($line);if($t===''){$gap=true;continue;}if(preg_match('/new contributors?|full changelog|made (?:their|its) first contribution/i',$t)){continue;}
   if(preg_match('/^#+\s*(.+)$/u',$t,$m)){$out[]='## '.$m[1];}elseif(preg_match('/^[*+-]\s+(.+)$/u',$t,$m)){$out[]='- '.preg_replace('/ by @[\w-]+(?: in ?)?(?: #\d+)?\s*$/u','',$m[1]);}elseif($t[0]!=='|'&&$out&&!$gap&&!in_array(end($out)[0],['#','|'],true)){$out[count($out)-1].=' '.$t;}else{$out[]=$t;}$gap=false;}
  return self::most(str_replace('**','',implode("\n",$out)),(int)CDCA_AI_Sources::policy('text_most'));
 }
 private static function most(string $t,int $most): string {if(mb_strlen($t)<=$most){return $t;}$p=mb_substr($t,0,$most);$i=mb_strrpos($p,"\n");return mb_substr($p,0,$i?:$most);}
 private static function fragment(string $html): string {return self::text(self::dom('<html><body>'.$html.'</body></html>')->getElementsByTagName('body')->item(0),'',(int)CDCA_AI_Sources::policy('text_most'));}
 /** @return array{title:string,published:int,text:string,links:list<string>} */
 public static function page(string $html,string $title='',?int $most=null): array {
  $d=self::dom($html);$own='';$time=0;$h1='';$links=[];
  foreach($d->getElementsByTagName('meta') as $m){$k=strtolower($m->getAttribute('property').$m->getAttribute('name').$m->getAttribute('itemprop'));$v=self::flat($m->getAttribute('content'));if($k==='og:title'&&$own===''){$own=$v;}if(!$time&&in_array($k,['article:published_time','datepublished','dcterms.date','date','publish-date','citation_publication_date'],true)){$time=self::time($v);}}
  if(!$time&&preg_match('/\\\\?"datePublished\\\\?"\s*:\s*\\\\?"([^"\\\\]{8,40})/',$html,$m)){$time=self::time($m[1]);}
  foreach($d->getElementsByTagName('h1') as $h){$h1=self::flat($h->textContent);if($h1!==''){break;}}
  if(!$time){foreach($d->getElementsByTagName('time') as $t){$time=self::time($t->getAttribute('datetime')?:self::flat($t->textContent));if($time){break;}}}
  $own=self::flat(preg_replace('/ [|–—-] [^|]{2,45}$/u','',$own));if($own===''||mb_strlen($h1)>=8&&!str_contains(mb_strtolower($h1),mb_strtolower($own))&&mb_strlen($h1)<200&&$own!==$h1&&similar_text($h1,$own)<mb_strlen($own)*.5){$own=$h1;}
  // The article is the longest <article> or <main>; a page without them is read whole.
  $root=null;$long=600;foreach(['article','main'] as $n){foreach($d->getElementsByTagName($n) as $e){$l=mb_strlen(self::flat($e->textContent));if($l>$long*($root?1.6:1)){$long=$l;$root=$e;}}}$root??=$d->getElementsByTagName('body')->item(0);cdca_need($root!==null,'ai_page');
  foreach($root->getElementsByTagName('a') as $a){$links[explode('?',$a->getAttribute('href'),2)[0]]=true;}
  $text=self::text($root,$title!==''?$title:($h1!==''?$h1:$own),$most??(int)CDCA_AI_Sources::policy('text_most'));
  if(!$time){$time=self::day(mb_substr(self::flat($root->textContent),0,1500));}
  return ['title'=>mb_substr($own,0,300),'published'=>$time,'text'=>$text,'links'=>array_map('strval',array_keys($links))];
 }
 /** The lines of one cell of a table stay apart: "$4" and "Cache hit $0.20" below it are two prices. */
 private static function cell(DOMElement $cell): string {
  $parts=[''];$walk=static function(DOMNode $n)use(&$walk,&$parts): void {foreach($n->childNodes as $c){
   if($c instanceof DOMText){$parts[count($parts)-1].=$c->nodeValue;continue;}if(!$c instanceof DOMElement){continue;}
   if($c->nodeName==='br'){$parts[]='';continue;}$block=in_array($c->nodeName,self::BLOCK,true);if($block){$parts[]='';}$walk($c);if($block){$parts[]='';}}};$walk($cell);
  return implode('; ',array_filter(array_map(self::flat(...),$parts),'strlen'));
 }
 private static function text(DOMNode $root,string $title,int $most): string {
  $out=[];$has=static function(DOMNode $n)use(&$has): bool {foreach($n->childNodes as $c){if($c instanceof DOMElement&&(in_array($c->nodeName,self::BLOCK,true)||$has($c))){return true;}}return false;};
  $say=static function(string $kind,string $t)use(&$out): void {$t=self::flat($t);if($t===''||$kind==='p'&&!preg_match('/\p{L}{2}/u',$t)){return;}$out[]=($kind==='h'?'## ':($kind==='li'?'- ':'')).$t;};
  $walk=static function(DOMNode $n)use(&$walk,&$out,$has,$say): void {
   $run='';$end=static function()use(&$run,$say): void {$say('p',$run);$run='';};
   foreach($n->childNodes as $c){
    if($c instanceof DOMText){$run.=$c->nodeValue;continue;}if(!$c instanceof DOMElement||in_array($c->nodeName,self::SKIP,true)||$c->hasAttribute('hidden')||$c->getAttribute('aria-hidden')==='true'){continue;}
    if(!in_array($c->nodeName,['body','main','article'],true)&&preg_match(self::NOISE,$c->getAttribute('class').' '.$c->getAttribute('id').' '.$c->getAttribute('role'))&&mb_strlen(self::flat($c->textContent))<4000){continue;}
    if($c->nodeName==='br'){$run.=' ';continue;}if(!in_array($c->nodeName,self::BLOCK,true)&&!$has($c)){$run.=$c->textContent;continue;}$end();
    if(preg_match('/^h[1-6]$/',$c->nodeName)){$say('h',$c->textContent);continue;}
    if($c->nodeName==='table'){foreach($c->getElementsByTagName('tr') as $r){$cells=[];foreach($r->childNodes as $x){if($x instanceof DOMElement&&in_array($x->nodeName,['td','th'],true)){$cells[]=self::cell($x);}}if(array_filter($cells,'strlen')){$out[]='| '.implode(' | ',$cells).' |';}}continue;}
    if($c->nodeName==='pre'){foreach(preg_split('/\R/u',mb_substr(trim($c->textContent),0,600))?:[] as $code){$code=trim(self::flat($code),'` ');if($code!==''){$out[]='`'.$code.'`';}}continue;}
    if($has($c)){$walk($c);continue;}$say($c->nodeName==='li'?'li':'p',$c->textContent);
   }$end();
  };$walk($root);$key=static fn(string $t)=>preg_replace('/[^\p{L}\p{N}]+/u','',mb_strtolower($t));
  $from=0;if($title!==''){foreach($out as $i=>$t){if(str_starts_with($t,'## ')&&$key($t)===$key($title)){$from=$i+1;break;}}}
  $kept=[];$size=0;$sentences=0;
  for($i=$from;$i<count($out);++$i){$t=$out[$i];$bare=preg_replace('/^(?:## |- )/','',$t);
   if($sentences>2&&mb_strlen($bare)<90&&preg_match(self::STOP,$bare)){break;}if($kept&&end($kept)===$t){continue;}
   if($t[0]!=='#'&&$t[0]!=='|'&&$t[0]!=='-'&&$t[0]!=='`'&&preg_match_all('/[\p{L}\p{N}]+/u',$bare)<3){continue;}
   if(preg_match('/^(?:listen to article|copy link|download pdf|sign up|min read|skip to)/i',$bare)){continue;}
   $sentences+=(int)preg_match('/[.!?]$/u',$bare);$size+=mb_strlen($t)+1;if($size>$most){break;}$kept[]=$t;}
  while($kept&&str_starts_with(end($kept),'## ')){array_pop($kept);}
  return implode("\n",$kept);
 }
}
