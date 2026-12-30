<?php
declare(strict_types=1);define('ABSPATH','/isolated/');define('CDCA_C2_ISOLATED_TEST',true);
/** The logos of the package: files, colours, names, the choice for a cover, the layout with long names, the yellow product of the queue. */
$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes';foreach(['policy','vendor-seed','brands','simple-icons','logo-image','logo-http','library','render'] as $m){require_once $p.'/cover/'.$m.'.php';}
$n=0;$ok=static function(string $what,bool $yes)use(&$n){if(!$yes){throw new RuntimeException('FAIL '.$what);}++$n;};
$B='CDCA_Logo_Brands';$L='CDCA_Logo_Library';$data=$B::data();

// ---- the files
$pictures=0;$names=[];foreach($data['brands'] as $b){$ok('names of '.$b['id'],$b['names']!==[]&&count($b['names'])<=16);foreach($b['names'] as $x){$ok('one brand for '.$x,$B::named($x)['id']===$b['id']);}
 if($b['package']==='simple'){$ok('colour of '.$b['id'],isset($data['simple_icons_hex'][$b['icon']]));continue;}
 $f=$B::root().'/png/'.$b['id'].'.png';$i=getimagesize($f);$ok('picture '.$b['id'],hash_file('sha256',$f)===$b['png_sha256']&&$i['mime']==='image/png'&&$i[0]===$b['width']&&$i[1]===$b['height']&&$i[0]<=384&&$i[1]<=192);$ok('to be seen on a cover: '.$b['id'],$B::visible($f)>=CDCA_Logo_Brands::MIN_VISIBLE);++$pictures;}
$lock=json_decode(file_get_contents($p.'/../resources/cover/simple-icons-lock.json'),true);$ok('one release of simple-icons',$data['packages']['simple']['version']===$lock['version']&&$data['packages']['simple']['sha256']===$lock['sha256']);
$ok('licences beside the pictures',str_contains(file_get_contents($B::root().'/LICENSES.txt'),'Copyright (c) 2023 LobeHub'));
$wanted=['Google Gemini','Hugging Face','Mistral AI','Ollama','vLLM','AMD','NVIDIA','Qwen','Alibaba Cloud','Claude','Anthropic','GitHub Copilot','DeepSeek','PyTorch','Google Cloud','ComfyUI','OWASP','European Union','Meta AI'];
foreach($wanted as $x){$ok('on the list of the owner: '.$x,$B::named($x)['new']===true);}$ok('nothing else is added',count(array_filter($data['brands'],static fn($b)=>$b['new']))===count($wanted));

// ---- colours
$ok('the red of Fortinet stays',$B::ink($B::hex('fortinet'))==='EE3124');foreach(['paloaltonetworks','f5','cisco','amd','qwen'] as $s){$ok('own colour: '.$s,$B::ink($B::hex($s))===$B::hex($s));}
foreach(['apple','vercel','ollama','githubcopilot','anthropic','owasp','europeanunion','citrix'] as $s){$ok('white: '.$s,$B::ink($B::hex($s))==='F1F6FC');}

// ---- a package of simple-icons with two marks, as on the server
$root=sys_get_temp_dir().'/brand-logos-'.bin2hex(random_bytes(5));mkdir($root,0700);mkdir($root.'/icons',0700);mkdir($root.'/lib',0700);$icons=[];
foreach(['fortinet'=>'Fortinet','ollama'=>'Ollama','paloaltonetworks'=>'Palo Alto Networks'] as $slug=>$title){$svg='<svg role="img" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><title>'.$title.'</title><path d="M4 4h16v16H4z"/></svg>';file_put_contents("$root/icons/$slug.svg",$svg);$icons[]=['title'=>$title,'slug'=>$slug,'source'=>'https://example.org/brand','sha256'=>hash('sha256',$svg)];}
$index=json_encode(['icons'=>$icons]);file_put_contents($root.'/index.json',$index);$GLOBALS['cdca_test_simple_icons_root']=$root;$GLOBALS['cdca_test_simple_icons_lock']=['version'=>'16.41.0','sha256'=>str_repeat('c',64),'index_sha256'=>hash('sha256',$index)];
$at=static function(array $image): array {$im=imagecreatefromstring($image['bytes']);$c=imagecolorsforindex($im,imagecolorat($im,intdiv(imagesx($im),2),intdiv(imagesy($im),2)));return [strtoupper(sprintf('%02x%02x%02x',$c['red'],$c['green'],$c['blue'])),$c['alpha']];};
$vendor=static fn(string $name,array $aliases=[])=>['id'=>CDCA_Logo_Seed::id($name),'display_name'=>$name,'domains'=>[],'aliases'=>$aliases,'brand_url'=>'','press_url'=>''];
try{
 $red=$B::image($vendor('Fortinet'));$ok('Fortinet is drawn in red',$at($red)===['EE3124',0]&&$red['origin']==='simple_icons'&&$red['provenance']['color']==='EE3124');
 $ok('Ollama is drawn in white',$at($B::image($vendor('Ollama')))===['F1F6FC',0]);$ok('another name of the brand finds the mark',$B::image($vendor('Palo Alto'))['provenance']['slug']==='paloaltonetworks');
 $gemini=$B::image($vendor('Google Gemini'));$ok('Gemini is the coloured original',$gemini['origin']==='brand_library'&&$gemini['provenance']['version']==='1.107.0'&&str_contains($gemini['provenance']['library_license'],'MIT')&&$at($gemini)[0]!==$at($red)[0]);
 $ok('Argo is the coloured original',$B::image($vendor('Argo Project'))['provenance']['package']==='@iconify-json/logos');$ok('no mark, no guess',$B::image($vendor('Example Vendor'))===null);
 $v=$L::candidate($vendor('Google Gemini'),$gemini,$gemini['source_url'],0);$ok('a candidate is no logo',!isset($v['logo']));$bad=$v['candidate'];$bad['provenance']['png_sha256']=str_repeat('a',64);$ok('changed origin refused',!$B::verify($v,$bad));$ok('not for another vendor',!$B::verify($vendor('Mistral AI'),$v['candidate']));
 // The black mark of before: it may not be approved any more, its red successor may; the old one stays known.
 $black=CDCA_Logo_Image::clean(file_get_contents("$root/icons/fortinet.svg"),'image/svg+xml',null,true);$proof=$red['provenance'];unset($proof['color']);$old=$L::candidate($vendor('Fortinet'),['origin'=>'simple_icons','provenance'=>$proof]+$black,$red['source_url'],0);$no=false;try{$L::approve($old,1,true);}catch(RuntimeException $e){$no=$e->getMessage()==='LOGO_COLOR_REQUIRED';}$ok('a black mark is not approved any more',$no);
 $was=$vendor('Fortinet');$was['logo']=['status'=>'approved']+$old['candidate'];$next=$L::approve($L::candidate($was,$red,$red['source_url'],0),1,true);$ok('the new one takes its place',$next['logo']['sha256']===$red['sha256']&&$next['logo_history'][0]['sha256']===$black['sha256']);
 $all=[$next['id']=>$next];$ok('an approved cover keeps the old logo',$L::stands($all,$next['id'],$black['sha256'])&&$L::stands($all,$next['id'],$red['sha256'])&&$L::stands($all,null,null));$ok('but not a foreign one',!$L::stands($all,$next['id'],str_repeat('b',64))&&!$L::stands([],$next['id'],$red['sha256']));$all[$next['id']]['rejections'][$black['sha256']]=['by'=>1];$ok('nor a rejected one',!$L::stands($all,$next['id'],$black['sha256']));

 // ---- which entry a name belongs to
 $with=static function(string $name,array $aliases=[],string $sha='')use($vendor){$v=$vendor($name,$aliases);$v['logo']=['status'=>'approved','sha256'=>$sha?:hash('sha256',$name)];return [$v['id']=>$v];};$bare=static function(string $name)use($vendor){$v=$vendor($name);return [$v['id']=>$v];};$name=static fn(?array $v)=>$v['display_name']??null;
 $c=$with('Palo Alto Networks')+$bare('Palo Alto')+$with('Fortinet')+$with('Argo')+$bare('Example Vendor')+$with('Progress Software')+$with('PHP Group');
 foreach(['Palo Alto'=>'Palo Alto Networks','palo_alto_networks'=>'Palo Alto Networks','Fortinet, Inc.'=>'Fortinet','FORTINET'=>'Fortinet','argoproj'=>'Argo','Argo Project'=>'Argo','Progress'=>'Progress Software','The PHP Group'=>'PHP Group','Example Vendor GmbH'=>'Example Vendor','Example'=>null,'Forti'=>null,''=>null,'Networks'=>null] as $x=>$want){$ok('entry for "'.$x.'"',$name($L::find($c,(string)$x))===$want);}
 $ok('two logos for one name are no answer',$L::find($with('Palo Alto')+$with('PALO  ALTO.'),'palo alto inc')===null);$ok('the exact name goes before a relative',$name($L::find($with('Palo Alto')+$with('Palo Alto Networks'),'Palo Alto'))==='Palo Alto');
 $cyber=static fn(string $vendor,string $product)=>['vendor'=>$vendor,'product'=>$product];$ok('Cybersecurity: the vendor',$name($L::pick($c,$cyber('Fortinet','FortiSandbox')))==='Fortinet');$ok('Cybersecurity: the product under its own name',$name($L::pick($c,$cyber('Unknown Maintainers','Argo CD')))==='Argo');$ok('Cybersecurity: a product that only contains a name has none',$L::pick($c,$cyber('Unknown Maintainers','Forms for Argo'))===null);
 $c=$with('Google')+$with('Google Gemini',['Gemini'])+$with('Google Cloud')+$with('Alibaba Cloud')+$with('Qwen')+$with('Claude')+$with('Anthropic')+$bare('Meta AI')+$with('Meta')+$with('European Union')+$with('OWASP')+$with('NVIDIA');
 $ai=static fn(string $company,string $product)=>['vendor'=>'','product'=>'','logo'=>['company'=>$company,'product'=>$product]];
 foreach([['Google','Gemini 3.1 Pro','Google Gemini'],['Google','Google DeepMind Gemini','Google Gemini'],['Google DeepMind','Gemini Robotics','Google Gemini'],['Google','Gemma 4','Google'],['Google DeepMind','AlphaFold','Google'],['Google','Google Cloud Run','Google Cloud'],['Alibaba Cloud','Qwen3-Coder','Qwen'],['Alibaba','Qwen3.5-397B-A17B','Qwen'],['Anthropic','Claude Opus 5','Claude'],['Anthropic','Project Glasswing','Anthropic'],['Meta','Meta AI app','Meta'],['European Commission','AI Act','European Union'],['OWASP','OWASP Top 10 for LLM Applications','OWASP'],['Halden Labs','Studio for Claude','' ],['Halden Labs','Larch 3',''],['NVIDIA','NVIDIA Nemotron 3','NVIDIA'],['','Claude Code','Claude']] as [$company,$product,$want]){$ok('AI News: '.$company.' / '.$product,(string)$name($L::pick($c,$ai($company,$product)))===$want);}
 $ok('an old AI cover without these names has no logo as before',$L::pick($c,['vendor'=>'','product'=>'Google Gemini','chips'=>[]])===null);

 // ---- the layout: logo and name stay left of the picture, whatever the length
 file_put_contents($root.'/lib/g.png',$gemini['bytes']);foreach(['rails','google'] as $x){copy($B::root().'/png/'.$x.'.png',$root.'/lib/'.$x.'.png');}$R='CDCA_Cover_Render';
 $long=['Google DeepMind Gemini','Gemini','Google DeepMind Gemini 3.1 Flash Image Preview','NVIDIA Nemotron 3 Ultra 550B Reasoning','Secure Firewall Management Center (FMC)','OWASP Top 10 for Large Language Model Applications','Alibaba Cloud Qwen3-Next-80B-A3B-Thinking','Meta Superintelligence Labs Muse Spark for WhatsApp Business'];$bare=0;
 foreach($long as $title){foreach(['g','rails','google'] as $file){$drawn=[];foreach([[1600,900],[1200,630]] as [$w,$h]){
  $l=$R::layout(['product'=>$title,'vendor'=>'','chips'=>[]],'It now writes the code and runs the tests itself',$w,$h,"$root/lib/$file.png");$limit=(int)round((72+920)*$w/1600);$t=$l['title'];
  foreach($t['lines'] as $s){$box=imagettfbbox($t['size'],0,dirname($p).'/resources/cover/SpaceGrotesk-Bold.ttf',$s);$ok($title.': the name ends before the picture',$t['x']+max($box[2],$box[4])-min($box[0],$box[6])<=$limit+2);}
  $g=$l['vendor_logo'];$drawn[]=$g!==null;if($g){$ok($title.': the logo stands left of the name and touches nothing',$g['x']>=0&&$g['x']+$g['width']<$t['x']&&$g['y']>=$l['rubric']['y']+$l['rubric']['height']&&$g['y']+$g['height']<=$t['y']+$t['line_height']&&$g['width']>0&&$g['height']>0);}else{++$bare;}
 }$ok($title.': both pictures alike',$drawn[0]===$drawn[1]);}}
 $l=$R::layout(['product'=>'Google DeepMind Gemini','vendor'=>'','chips'=>[]],'It now writes the code',1600,900,$root.'/lib/g.png');$ok('Google DeepMind Gemini has its logo',$l['vendor_logo']!==null);
 // One endless word has no room beside a logo: the cover is made without it, never refused for its sake.
 $word='Qwen3-Next-80B-A3B-Thinking';$l=$R::layout(['product'=>$word,'vendor'=>'','chips'=>[]],'A line',1600,900,$root.'/lib/google.png');$plain=$R::layout(['product'=>$word,'vendor'=>'','chips'=>[]],'A line',1600,900);$ok('no room, no logo, but a cover',$l===$plain&&$l['vendor_logo']===null);
}finally{foreach(array_merge(glob($root.'/icons/*'),glob($root.'/lib/*'),[$root.'/index.json']) as $f){unlink($f);}rmdir($root.'/icons');rmdir($root.'/lib');rmdir($root);}

// ---- the yellow product of the queue, held against the function of the theme
function cdca_article_escape($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}function esc_html($v){return cdca_article_escape($v);}
require $p.'/queue-headline.php';$theme=file_get_contents(__DIR__.'/../wp-content/themes/cyberdat/inc/components.php');$a=strpos($theme,'function cyberdat_headline(');eval(substr($theme,$a,strpos($theme,"\n}",$a)+2-$a));
foreach([['Attackers bypass the login of SharePoint Server','SharePoint Server'],['Attackers bypass the login of SharePoint','SharePoint Server'],['Cisco Secure Firewall Management Center hands out root','Secure Firewall Management Center (FMC)'],['FMC hands out root','Secure Firewall Management Center (FMC)'],['A flaw in Brotli & friends breaks "nginx"','Brotli'],['The dawn of a bug','Dawn'],['Google Gemini 3.1 Pro costs half','Gemini 3.1 Pro'],['Nothing to see here','FortiSandbox'],['FortiSandbox lets strangers run commands','FortiSandbox'],['Größe zählt: Käse Server fällt um','Käse Server'],['GEMINI 3.1 pro is out','Gemini 3.1 Pro'],['x','']] as [$title,$product]){
 $place=cdca_product_place($title,$product);$mine=$place===null?esc_html($title):esc_html(substr($title,0,$place[0])).'<span class="cd-product">'.esc_html(substr($title,...$place)).'</span>'.esc_html(substr($title,$place[0]+$place[1]));$ok('as on the site: '.$title,$mine===cyberdat_headline($title,$product));}
$page=static fn(string $h1,string $product)=>'<article><h1>'.$h1.'</h1><dl><div><dt>Product</dt><dd class="x">'.$product.'</dd></div></dl></article>';
$ok('a plain headline',str_contains(cdca_queue_headline($page('A flaw in Tom &amp; Jerry opens doors','Tom &amp; Jerry'),[]),'<h1>A flaw in <span class="cdca-product">Tom &amp; Jerry</span> opens doors</h1>'));
$ok('inside the frame of the edit',str_contains(cdca_queue_headline($page('<span class="cdca-own" data-cdca-own="headline">A flaw in FortiSandbox</span>','FortiSandbox'),[]),'data-cdca-own="headline">A flaw in <span class="cdca-product">FortiSandbox</span></span></h1>'));
$marked=$page('Secure <mark class="w">Mail Server</mark> falls','Secure Mail Server');$ok('a mark of the check stays readable',str_contains(cdca_queue_headline($marked,[]),'<h1><span class="cdca-product">Secure </span><mark class="w">Mail Server</mark> falls</h1>'));
$ok('without a product nothing changes',cdca_queue_headline('<h1>Title</h1>',[])==='<h1>Title</h1>'&&cdca_queue_headline($page('Title','Other'),[])===$page('Title','Other'));
$ok('AI News by its key facts',str_contains(cdca_queue_headline('<h1>Larch 3 is out</h1>',['schema'=>'cyberdat-ai-news-document/1','key_facts'=>[['name'=>'Company','value'=>'Halden'],['name'=>'Model','value'=>'Larch 3']]]),'<h1><span class="cdca-product">Larch 3</span> is out</h1>'));
echo json_encode(['status'=>'PASS','checks'=>$n,'brands'=>count($data['brands']),'pictures'=>$pictures,'long names without room for a logo'=>$bare]),"\n";
