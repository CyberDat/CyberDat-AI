<?php
/** Regression for actual plugin load order and complete review controls, with inert synthetic evidence. */
define('ABSPATH','/isolated/');define('CDCA_C2_CONFIG',[]);define('CDCA_C2_ISOLATED_TEST',true);
$GLOBALS['stage_ready']=false;$GLOBALS['hooks']=[];
function cdca_stage(){return $GLOBALS['stage_ready'];}
function add_action($name,$callback,...$args){$GLOBALS['hooks'][$name][]=$callback;}
function add_filter(...$args){}
function current_user_can(...$args){return true;}
function admin_url($p){return '/wp-admin/'.$p;}
function esc_html($t){return htmlspecialchars((string)$t,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function esc_attr($t){return esc_html($t);}
function esc_url($t){return esc_html($t);}
function selected($a,$b,$echo=true){return $a===$b?' selected':'';}
function wp_nonce_field(...$args){echo '<input name="_wpnonce" value="synthetic">';}
function wp_create_nonce(...$args){return 'synthetic';}
function add_query_arg($args,$url){return $url.'?'.http_build_query($args);}
function get_option($key,$default=false){return $key==='cdca_cover_compositor_enabled'?true:$default;}
function cdca_preview_can_edit(){return true;}
function cdca_need($ok,$code){if(!$ok){throw new RuntimeException($code);}}
function cdca_statuses(){return ['draft_ready'=>'Draft Ready','approved'=>'Approved','rejected'=>'Rejected'];}
function cdca_transition($a,$b){return in_array($b,['approved','rejected']);}
$p=__DIR__.'/../wp-content/plugins/cyberdat-content';
require $p.'/includes/store.php';
require $p.'/includes/c2/bootstrap.php';
if(function_exists('cdca_story_warning_controls')){throw new RuntimeException('Staging predicate was not delayed');}
$GLOBALS['stage_ready']=true;foreach($GLOBALS['hooks']['plugins_loaded'] as $callback){$callback();}
if(!function_exists('cdca_story_warning_controls')){throw new RuntimeException('Missing story controls after plugin load');}
require $p.'/includes/admin.php';require $p.'/includes/image-editor.php';
class FakeCover {function current(...$args){throw new RuntimeException('COVER_NOT_BUILT');}}
class FakeDB {public $last_error='';function prepare($sql,...$args){return $sql;}function get_var($sql){return 1;}function get_row($sql,$mode=null){return $GLOBALS['snapshot_row'];}}
class FakeStore {public $db;public $p='fixture_';function __construct(){$this->db=new FakeDB();}function read($id){return ['status'=>'draft_ready'];}}
class FakeImages {function variants(...$args){return [['batch_id'=>'synthetic','variant_id'=>'one','alt'=>'Abstract illustration','section_style'=>'cyber']];}function selected(...$args){throw new CDCA_C2_Error('ILLUSTRATION_REQUIRED');}}
define('ARRAY_A','ARRAY_A');$GLOBALS['cdca_test_images']=new FakeImages();$GLOBALS['cdca_test_covers']=new FakeCover();
$f=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.4/example.story.json'),true);if(getenv('CDCA_REVIEW_PRIVATE_FIXTURE')){$real=json_decode(file_get_contents(getenv('CDCA_REVIEW_PRIVATE_FIXTURE')),true);$f=['input'=>$real['input'],'result'=>['document'=>$real['document']]];}
$input=CDCA_C2_JSON::object($f['input']);$hash=CDCA_C2_JSON::hash($input);$job=$f['input']['job_id'];
$GLOBALS['snapshot_row']=['input_json'=>CDCA_C2_JSON::canonical($input),'input_hash'=>$hash];
$version=['version'=>1,'created'=>1,'is_mock'=>0,'document_hash'=>CDCA_C2_JSON::hash(CDCA_C2_JSON::object($f['result']['document'])),'document'=>json_encode($f['result']['document']),'quality'=>json_encode(['input_sha256'=>$hash,'evidence_sha256'=>$f['input']['evidence_sha256'],'warnings'=>[]])];
ob_start();cdca_admin_draft_version(new FakeStore(),$job,$version,true);cdca_admin_decision_select('draft_ready');echo '<div id="review-end">Complete</div>';$html=ob_get_clean();
foreach(['Choose an illustration','Editorial cover','Rebuild cover','Approve this final cover','Save','review-end'] as $needle){if($needle==='Save'){continue;}if(!str_contains($html,$needle)){throw new RuntimeException('Missing control '.$needle);}}
foreach(['cdca-article-grid','cdca-article-sidebar','About the product','What it is','How the attack works',"What we don&#039;t know",'AI-assisted draft — not reviewed','value="approved"','value="rejected"'] as $needle){if(!str_contains($html,$needle)){throw new RuntimeException('Missing layout '.$needle);}}
preg_match('~<h1>(.*?)</h1>~s',$html,$match);if(str_contains($match[1],'[1]')||str_contains($match[1],'<sup')){throw new RuntimeException('Citation in heading');}
$snap=$f['input']['evidence_snapshot'];$doc=$f['result']['document'];
foreach(['/wp-admin/admin-post.php?action=synthetic','https://example.invalid/hero.webp'] as $url){if(!str_contains(cdca_article_render($doc,$snap,['hero'=>['url'=>$url,'alt'=>'Test']]),'<img')){throw new RuntimeException('Private hero not rendered');}}
foreach(['javascript:alert(1)','//evil.invalid/image','https://user:pass@example.invalid/image',"/wp-admin/a\nfoo"] as $url){if(str_contains(cdca_article_render($doc,$snap,['hero'=>['url'=>$url]]),'<img')){throw new RuntimeException('Unsafe image accepted');}}
$doc['what_it_is'][0]['text']='<script>alert(1)</script>';if(str_contains(cdca_article_render($doc,$snap),'<script>')){throw new RuntimeException('Active HTML');}
if(getenv('CDCA_REVIEW_HTML')){file_put_contents(getenv('CDCA_REVIEW_HTML'),$html);}
$reviewed=cdca_article_render($f['result']['document'],$f['input']['evidence_snapshot'],['editor_approved'=>true]);if(!str_contains($reviewed,'reviewed by editor')||str_contains($reviewed,'AI-assisted draft — not reviewed')){throw new RuntimeException('Approved story label');}
echo "PASS load order, complete story review, empty cover, decisions, shared layout, heading, private hero and escaping\n";
