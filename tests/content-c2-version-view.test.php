<?php
/** Versions as the reader sees them: one table for the page, "Fixed in" and FIX on the cover (owner 29.12). Synthetic products; the forms are those of real records. */
declare(strict_types=1);
define('ABSPATH','/isolated/');$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/';require $p.'version-view.php';require $p.'cover/policy.php';require $p.'cover/render.php';
$n=0;$ok=static function(string $name,bool $yes)use(&$n): void {if(!$yes){fwrite(STDERR,"FAIL $name\n");exit(1);}++$n;};
$row=static fn(string $c,string $v,string $f)=>['component'=>$c,'vulnerable'=>$v,'fixed'=>$f];
$snap=static fn(string $vendor,string $product,string $text='')=>['story_support'=>['product'=>$product],'scope'=>['target'=>['vendor'=>$vendor]],'sources'=>[['fragments'=>[['text'=>$text]]]]];
$see=static fn(array $rows,array $s,array $worker=[])=>array_map('array_values',cdca_version_view($rows,$worker,$s));
// Signs become words and no limit moves.
foreach([['>=1.74.2, <1.83.7','1.74.2 before 1.83.7'],['>= 13.0.0, < 13.5.9','13.0.0 before 13.5.9'],['=> 11.1.4 < 12.3.5','11.1.4 before 12.3.5'],['=>14.0 <14.2.25','14.0 before 14.2.25'],['<=5.22.8','through 5.22.8'],['≤ 1.0.0','through 1.0.0'],['>=2.0 <=2.9','2.0 through 2.9'],['>1.0 <=1.4','after 1.0 through 1.4'],['> 1.0, < 1.5','after 1.0, before 1.5'],['< 1.0 || >=2.0 <2.3','before 1.0; 2.0 before 2.3'],['>=4.0','4.0 and later'],['= 3.1','3.1']] as [$in,$out]){$ok("words $in",cdca_version_words($in)===$out);$ok("words twice $in",cdca_version_words($out)===$out);}
foreach(['before 7.1','10.3 (10.3.0.18) and earlier','15.5 and earlier','14.1 FIPS before 72.61','all versions','a < b','>=1.0 except 1.4','<1.0 with SAML on'] as $kept){$ok("kept $kept",cdca_version_words($kept)===$kept);}
$ok('fix is its first release',cdca_version_words('>=1.83.7',true)==='1.83.7'&&cdca_version_words('15.5.5-014',true)==='15.5.5-014');
// A build carries its branch; a release that only looks close does not.
$ok('branch',$see([$row('Gate','14.1 before 72.61','72.61'),$row('Gate','13.1 FIPS before 37.272','37.272')],$snap('Vates','Vates Gate'))===[['Vates Gate','14.1 before 14.1-72.61','14.1-72.61'],['Vates Gate','13.1 FIPS before 13.1-37.272','13.1-37.272']]);
$same=[$row('Vates Orchestra','5.10 before 5.10.259','5.10.259'),$row('Vates Orchestra','6.1 before 6.1.176','6.1.176')];$ok('full releases stay',cdca_version_view($same,[],$snap('Vates','Vates Orchestra'))===$same);
$same=[$row('Vates Orchestra','1.0 before 2.4','2.4'),$row('Vates Orchestra','3.0 before 3.6','3.6')];$ok('ranges over a major stay',cdca_version_view($same,[],$snap('Vates','Vates Orchestra'))===$same);
$same=[$row('Vates Orchestra','14.1 before 72.61','72.61')];$ok('one branch proves nothing',cdca_version_view($same,[],$snap('Vates','Vates Orchestra'))===$same);
// Names a reader can look for.
$ok('maker',$see([$row('quill','before 7.1.2','7.1.2')],$snap('Vates','Quill'))[0][0]==='Vates Quill');
$ok('family',array_column($see([$row('ADX','before 14.1-7.3','14.1-7.3'),$row('Portal','before 14.1-7.3','14.1-7.3')],$snap('Vates','NetGate ADX and NetGate Portal')),0)===['NetGate ADX','NetGate Portal']);
$ok('family by the words of the source',array_column($see([$row('ADX','before 14.1-7.3','14.1-7.3')],$snap('Vates','NetGate','Update NetGate ADX now.')),0)===['NetGate ADX']&&array_column($see([$row('ADX','before 14.1-7.3','14.1-7.3')],$snap('Vates','NetGate')),0)===['ADX']);
$ok('package',$see([$row('quill-llm (pip)','<=1.0.0','1.0.1')],$snap('Vates','Quill LLM'))[0]===['Quill LLM','through 1.0.0','1.0.1']);
$ok('two packages keep their names',array_column($see([$row('quill (npm)','<2','2'),$row('quill (pip)','<3','3')],$snap('Vates','Quill')),0)===['quill (npm)','quill (pip)']);
$ok('maker is in the name already',$see([$row('Vates Orchestra','before 2','2')],$snap('Vates','Vates Orchestra'))[0][0]==='Vates Orchestra'&&$see([$row('Vates Quill','before 2','2')],$snap('Vates Project','Vates Quill'))[0][0]==='Vates Quill');
$ok('rows of the article keep their names',cdca_version_view([],[$row('ADX','>=1.0, <1.2','1.2')],$snap('Vates','NetGate','NetGate ADX'))===[$row('ADX','1.0 before 1.2','1.2')]);
// "Fixed in" and FIX: whole, no addresses, nothing twice.
$rows=[$row('A','15.5 and earlier','15.5.5-014'),$row('B','before 12.2.4-h5','12.2.4-h5'),$row('C','3.1','3.1 Patch 12'),$row('D','2','see b.example/x'),$row('E','1','Migrate to a fixed release'),$row('F','0','1.0.45, 1.3.21'),$row('G','0','15.5.5-014'),$row('H','9','')];
$ok('fixes',cdca_version_fixes($rows)===['15.5.5-014','12.2.4-h5','3.1 Patch 12','1.0.45','1.3.21']);
$chips=static fn(array $v)=>['product'=>'Vates Orchestra Platform','chips'=>[['kind'=>'kev','text'=>'ACTIVELY EXPLOITED'],['kind'=>'fix','text'=>'FIX: '.implode(' · ',$v),'versions'=>$v],['kind'=>'cvss','text'=>'CVSS 9.8']]];$texts=static fn(array $f,int $w,int $h)=>implode('|',array_column(CDCA_Cover_Render::layout($f,'An unauthenticated attacker runs code on the server remotely',$w,$h)['chips'],'text'));
$ok('cover names a build whole',str_contains($texts($chips(['15.5.5-014','16.0.4-302']),1200,630),'FIX: 15.5.5-014 · 16.0.4-302'));
$many=$chips(array_map(static fn($i)=>"10.0.2010$i.7940",range(1,12)));$ok('a list with no room is named by the table on both pictures',str_contains($texts($many,1600,900),'FIX: SEE THE TABLE')&&str_contains($texts($many,1200,630),'FIX: SEE THE TABLE')&&!str_contains($texts($many,1600,900),'7940'));
echo json_encode(['status'=>'PASS','checks'=>$n]),"\n";
