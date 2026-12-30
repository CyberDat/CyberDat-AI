<?php
/** The product in the headline of a draft is yellow in Content Queue, as on the site. Only the screen of the queue; no saved text changes. */
declare(strict_types=1);
defined('ABSPATH') || exit;

/** Where the product stands in a headline, [byte offset, length], or null. The rule of the theme, cyberdat_headline(); a test holds both together. */
function cdca_product_place(string $title,string $product): ?array {
 $name=trim(preg_replace('/\s*\([^()]*\)/u','',$product));$names=[trim($product),$name];$words=preg_split('/\s+/u',$name,-1,PREG_SPLIT_NO_EMPTY);$plain=true;
 while(count($words)>1){$left=array_pop($words);$plain=$plain&&preg_match('/^(?:\p{Ll}.*|(?i:server|software|appliances?|firmware|platform|services?|models?|family|series|api))$/u',$left);if($plain||count($words)>1){$names[]=implode(' ',$words);}}
 if(preg_match_all('/\(([^()\s]{3,})\)/u',$product,$short)){$names=array_merge($names,$short[1]);}
 foreach($names as $try){if(mb_strlen($try)<2||!preg_match('/\p{L}/u',$try)){continue;}
  if(preg_match('/(?<![\p{L}\p{N}])'.preg_replace('/\s+/u','\s+',preg_quote($try,'/')).'(?![\p{L}\p{N}])/u'.(preg_match('/\s/u',$try)?'i':''),$title,$m,PREG_OFFSET_CAPTURE)){return [$m[0][1],strlen($m[0][0])];}}
 return null;
}
/** The product of a draft: AI News names it among its key facts, a C2 article in the key facts of the finished page. */
function cdca_queue_product(string $html,array $doc): string {
 if(($doc['schema']??'')==='cyberdat-ai-news-document/1'){$f=array_column($doc['key_facts']??[],'value','name');return (string)($f['Model']??$f['Product']??'');}
 return preg_match('~<dt>Product</dt><dd\b[^>]*>(.*?)</dd>~s',$html,$m)?trim(html_entity_decode(strip_tags($m[1]),ENT_QUOTES|ENT_HTML5,'UTF-8')):'';
}
/** The article with the product marked in its first h1. The headline may hold the marks of the check and the frame of the owner's edit. */
function cdca_queue_headline(string $html,array $doc): string {
 $product=cdca_queue_product($html,$doc);if($product===''||!preg_match('~<h1\b[^>]*>(.*?)</h1>~s',$html,$m,PREG_OFFSET_CAPTURE)){return $html;}
 $parts=preg_split('~(<[^>]*>)~',$m[1][0],-1,PREG_SPLIT_DELIM_CAPTURE);$plain='';foreach($parts as $i=>$p){if($i%2===0){$plain.=html_entity_decode($p,ENT_QUOTES|ENT_HTML5,'UTF-8');}}
 $place=cdca_product_place($plain,$product);if($place===null){return $html;}[$from,$to]=[$place[0],$place[0]+$place[1]];$at=0;$out='';$mark=0;
 foreach($parts as $i=>$p){
  if($i%2===1){$mark+=str_starts_with($p,'<mark')?1:($p==='</mark>'?-1:0);$out.=$p;continue;}
  $t=html_entity_decode($p,ENT_QUOTES|ENT_HTML5,'UTF-8');$a=max(0,$from-$at);$b=min(strlen($t),$to-$at);$at+=strlen($t);
  // Text under a mark of the check stays dark on its own light ground.
  if($a>=$b||$mark>0){$out.=$p;continue;}$e='cdca_article_escape';$out.=$e(substr($t,0,$a)).'<span class="cdca-product">'.$e(substr($t,$a,$b-$a)).'</span>'.$e(substr($t,$b));
 }
 return substr($html,0,$m[1][1]).$out.substr($html,$m[1][1]+strlen($m[1][0]));
}
