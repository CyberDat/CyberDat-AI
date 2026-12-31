<?php
/**
 * What goes to the PC for the translation is what it was in bbcdd6c, word for word and with the same hash: a translation that is
 * stored keeps belonging to its article. Synthetic, no database. The fixture was written by the code of that commit:
 *   php tests/content-c2-telegram-texts.test.php --write PLUGINS_OF_THAT_COMMIT
 */
declare(strict_types=1);
define('ABSPATH','/unit-test/');$write=($argv[1]??'')==='--write';$p=($write?rtrim($argv[2],'/'):dirname(__DIR__).'/wp-content/plugins').'/';$c=$p.'cyberdat-content/includes/';
function add_filter(...$a){}function add_action(...$a){}function register_activation_hook(...$a){}function register_deactivation_hook(...$a){}
foreach(['esc_html','esc_attr','esc_url'] as $f){if(!function_exists($f)){eval("function $f(\$t){return htmlspecialchars((string)\$t,ENT_QUOTES,'UTF-8');}");}}
function cdan_topics(){return ['models'=>'Models'];}
foreach(['contracts.php','c2/error.php','c2/unicode.php','c2/json.php'] as $f){require_once $c.$f;}foreach(['limits','enrichment','page'] as $f){if(is_file($c.'c2/'.$f.'.php')){require_once $c.'c2/'.$f.'.php';}}
require_once $p.'cyberdat-ai-news/includes/document.php';require_once $c.'page-marks.php';require_once $c.'article-render.php';foreach(['document','render'] as $f){require_once $c.'ainews/'.$f.'.php';}require_once $c.'telegram/text.php';
$S=dirname(__DIR__).'/schemas/content-agent-c2/';$read=static fn(string $f)=>json_decode(file_get_contents($S.$f),true);
$pages=$read('v2.5/example.page.json');$group=$read('v2.5/example.group.json');$story=$read('v2.4/example.story.json');$old=$read('v2.3/example.explained-cycle.json');$inv=json_decode(file_get_contents(__DIR__.'/fixtures/content-c2-investigation/example.json'),true)['input'];
$source=['id'=>'S1','publisher'=>'Halden Labs','title'=>'Larch 3','url'=>'https://halden.example/blog/larch-3','published_at'=>'2030-05-14','role'=>'first_party','supplementary'=>false,'text'=>'Halden Labs releases Larch 3 with 40 billion parameters.'];
$ai=['schema'=>CDCA_AI_Document::DOCUMENT,'language'=>'en','type'=>'model_release','topic'=>'models','headline'=>'Larch 3 costs $2 per million input tokens','dek'=>'Halden Labs has a new model.','short_version'=>['Larch 3 is a new model.','It has 40 billion parameters.','It costs less than Larch 2.'],'what_is_new'=>['Halden Labs has released Larch 3. It has 40 billion parameters.'],'why_it_matters'=>['Long inputs become cheaper.'],'the_numbers'=>['Larch 2 costs $4.'],'how_to_try'=>[],'unknowns'=>['The license is not named.'],'key_facts'=>[['name'=>'Model','value'=>'Larch 3'],['name'=>'Price','value'=>'$2 per million input tokens']],
 'term_name'=>'','term_text'=>'','cover_company'=>'Halden Labs','cover_product'=>'Larch 3','cover_line'=>'Half the price of Larch 2','commands'=>'','chart_caption'=>'Price','chart_by'=>'Halden Labs','chart_rows'=>[['label'=>'Larch 2','value'=>'$4'],['label'=>'Larch 3','value'=>'$2']],'source_ids'=>['S1'],'marks'=>[]];
$cases=['document 8, a group'=>[$pages['group']['document'],$group['input']['evidence_snapshot']],'document 8, an investigation'=>[$pages['investigation']['document'],$inv['evidence_snapshot']],'document 6'=>[$group['result']['document'],$group['input']['evidence_snapshot']],
 'document 5'=>[$story['result']['document'],$story['input']['evidence_snapshot']],'document 4'=>[$old['complete']['result']['document'],$old['claim_response']['job']['input']['evidence_snapshot']],'AI News'=>[$ai,['schema'=>'cyberdat-ai-news-evidence/1','event'=>'larch-3','sources'=>[$source]]]];
$got=[];foreach($cases as $name=>[$doc,$snapshot]){$texts=CDCA_TG_Text::texts(CDCA_TG_Text::blocks($doc,$snapshot),CDCA_TG_Text::names($doc,$snapshot));$got[$name]=['hash'=>CDCA_TG_Text::hash($texts),'texts'=>array_map(static fn($t)=>$t['id'].' '.$t['kind'].' '.$t['text'],$texts)];}
$file=__DIR__.'/fixtures/content-c2-telegram-texts.json';if($write){file_put_contents($file,json_encode($got,JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES)."\n");echo 'written '.count($got)."\n";exit;}
$want=json_decode(file_get_contents($file),true);$n=0;foreach($want as $name=>$w){if(count($w['texts'])<5||$w!==($got[$name]??null)){fwrite(STDERR,'FAIL '.$name.' '.json_encode(array_diff($w['texts'],$got[$name]['texts']??[]),JSON_UNESCAPED_UNICODE)."\n");exit(1);}$n+=count($w['texts']);}
if(count($got)!==count($want)){fwrite(STDERR,"FAIL count\n");exit(1);}echo 'PASS telegram-texts: '.count($want)." articles, $n texts and their hashes are those of bbcdd6c\n";
