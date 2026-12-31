<?php
/** Root News must beat a real category without /category/; pure filter tests, no DB writes. */
define('ABSPATH',__DIR__);
$hooks=[];
function add_filter($name,$callback,...$rest){$GLOBALS['hooks'][$name][]=$callback;}
function add_action(...$a){}
function is_404(){return false;}
function get_bloginfo(...$a){return 'CyberDat';}
function user_trailingslashit($s){return rtrim($s,'/').'/';}
function cyberdat_ai_news_active(){return true;}
require __DIR__.'/lib/theme-stubs.php';
require __DIR__.'/../wp-content/themes/cyberdat/inc/news.php';
$n=0;function same($a,$b,$why){global $n;++$n;if($a!==$b){throw new RuntimeException($why.' '.json_encode([$a,$b]));}}
$old=['news/?$'=>'index.php?cat=13','news/page/([0-9]+)/?$'=>'index.php?cat=13&paged=$matches[1]','news/feed/?$'=>'index.php?cat=13&feed=rss2','ai-news/?$'=>'index.php?post_type=ai_news','story/([^/]+)/?$'=>'index.php?name=$matches[1]'];
$rules=$hooks['option_rewrite_rules'][0]($old);
$route=static function($url)use($rules){foreach($rules as $pattern=>$query){if(preg_match('~^'.$pattern.'~',$url,$matches)){return preg_replace_callback('/\$matches\[(\d+)\]/',static fn($m)=>$matches[(int)$m[1]],$query);}}return null;};
foreach(['news','news/'] as $url){same('index.php?editorial_format=news',$route($url),'category 13 must lose root News');}
same('index.php?editorial_format=news&paged=2',$route('news/page/2/'),'pagination');
same('index.php?editorial_format=news&feed=rss2',$route('news/feed/'),'the feed of News has the list of News, not the category 13');
same('index.php?editorial_format=news&cyberdat_news_topic=ai',$route('news/ai/'),'the tab AI');
same('index.php?editorial_format=news&cyberdat_news_topic=ai&paged=2',$route('news/ai/page/2/'),'the second page of AI');
same('index.php?ai_news=example-story',$route('news/ai/example-story/'),'an AI story');
same('index.php?post_type=ai_news&feed=rss2',$route('news/ai/feed/'),'the feed of AI is not a story');
foreach(['/ai-news'=>'','/ai-news/'=>'','/ai-news/page/2/'=>'','/ai-news/topic/models/'=>'','/ai-news/example-story/'=>'example-story/','/ai-news/feed/'=>'feed/'] as $path=>$rest){same('https://staging.cyberdat.eu/news/ai/'.$rest,cyberdat_news_moved($path),'moved '.$path);}
foreach(['/','/news/','/ai-newsletter/','/tools/ai-news/'] as $path){same('',cyberdat_news_moved($path),'not moved '.$path);}
same('index.php?name=example',$route('story/example/'),'article URL unchanged');
same('index.php?editorial_format=news&cyberdat_news_topic=cybersecurity',$route('news/cybersecurity/'),'topic unchanged');
foreach($old as $key=>$value){same($value,$rules[$key],'stored rule not changed');}
cyberdat_news_request(['topic'=>'','page'=>1]);
same('News',cyberdat_news_heading(),'News h1');
same('News',$hooks['document_title_parts'][0](['title'=>'Cybersecurity News'])['title'],'WP title');
same('News - CyberDat',$hooks['rank_math/frontend/title'][0]('Cybersecurity News'),'SEO title');
foreach([
 'C-176 LeoBlog up to ba880b63 allows attackers to read data.'=>'C-176 LeoBlog',
 'Themify Themify Event Post themify-event-post before 2.0 allows attackers to read data.'=>'Themify Event Post',
 'CodePeople2 Sell Downloads sell-downloads before 2.0 allows attackers to read data.'=>'CodePeople2 Sell Downloads',
 'Kings Plugins B2BKing b2bking-wholesale-for-woocommerce before 2.0 allows attackers to read data.'=>'Kings Plugins B2BKing',
] as $input=>$want){same($want,cyberdat_signal_product($input),'clean product');}
same('could allow server-side request forgery',cyberdat_signal_danger('Example Router could allow server-side request forgery.This issue affects other releases.'),'no-space sentence boundary');
same('allows Stored XSS',cyberdat_signal_danger('Example Router allows Stored XSS.This issue affects other releases.'),'acronym sentence boundary');
same('',cyberdat_signal_danger('MinIO AIStor allows an allow condition or avoids a deny condition in a policy.'),'policy fragment is not a danger');
same('allows attackers to read data',cyberdat_signal_danger('Router 2.3.4 allows attackers to read data. More information.'),'version is not sentence boundary');
same('',cyberdat_signal_danger('Example Router allows attackers to bypass origin restrictions because re.Pattern.match() anchors only the start.'),'never emit a split identifier as a sentence');
same('',cyberdat_signal_product('brook-web through 1.1 contains an OS command injection vulnerability in the AddPort resource that allows attackers to run commands.'),'a resource is not the product');
foreach(['Medium','Low','Not rated',''] as $severity){same(null,cyberdat_signal_text(['source'=>'nvd','severity'=>$severity,'summary'=>'Example Router allows attackers to read data.']),'NVD only high or critical');}
echo "PASS news-address: $n checks\n";
