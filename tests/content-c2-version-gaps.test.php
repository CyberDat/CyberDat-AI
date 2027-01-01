<?php
/** What the version table may not lose on its way to the page (owner 01.01.2027). Synthetic products; the forms are those of real sources. No network, no database. */
declare(strict_types=1);
define('ABSPATH','/isolated/');$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/';require $p.'version-view.php';
$options=[];function get_option($k,$d=false){return $GLOBALS['options'][$k]??$d;}function add_option($k,$v,$x='',$y=false){$GLOBALS['options'][$k]=$v;return true;}
require $p.'version-gaps.php';
$n=0;$ok=static function(string $name,$got,$want=true)use(&$n): void {if($got!==$want){fwrite(STDERR,"FAIL $name\n".json_encode($got)."\n");exit(1);}++$n;};
$row=static fn(string $c,string $v,string $f)=>['component'=>$c,'vulnerable'=>$v,'fixed'=>$f];
$source=static fn(string $role,string $text,string $title='Advisory',bool $record=false)=>['role'=>$role,'title'=>$title,'fragments'=>[['locator'=>$record?'CVE:/x#template=cna-affected/1':'HTML:/p','text'=>$text]]]+($record?['cna_record'=>['cve'=>'CVE-2026-90001']]:[]);
$snap=static fn(array $sources,string $product='Quill Gate',int $rules=2)=>['version_table'=>$rules,'story_support'=>['product'=>$product],'scope'=>['target'=>['vendor'=>'Vates']],'sources'=>$sources];
$see=static fn(array $rows,array $s)=>array_map('array_values',cdca_version_gaps($rows,$s));

// A branch of the record that no row names.
$rows=[$row('Quill Gate 21.x','21.0.0 before 21.0.0.2','21.0.0.2'),$row('Quill Gate 17.x','17.5.0 before 17.5.1.6','17.5.1.6')];
$record=$source('vendor_advisory',"Quill Gate: affected 21.0.0 before 21.0.0.2; fixed in 21.0.0.2.\nQuill Gate: affected 17.5.0 before 17.5.1.6; fixed in 17.5.1.6.\nQuill Gate: affected 16.1.0 and later 16.x releases.",'Record',true);
$ok('a-branch-without-a-fix-has-its-row',array_slice($see($rows,$snap([$record])),2),[['Quill Gate','16.1.0 and later 16.x releases','']]);
$ok('the-rows-before-it-stay',array_slice(cdca_version_gaps($rows,$snap([$record])),0,2),$rows);
$ok('an-older-payload-keeps-its-table',cdca_version_gaps($rows,$snap([$record],'Quill Gate',1))===$rows&&cdca_version_gaps($rows,array_diff_key($snap([$record]),['version_table'=>1]))===$rows);
$ok('a-row-open-downwards-speaks-of-older-branches',cdca_version_gaps([$row('Quill Gate','before 21.0.0.2','21.0.0.2')],$snap([$record])),[$row('Quill Gate','before 21.0.0.2','21.0.0.2')]);
$ok('all-versions-too',count(cdca_version_gaps([$row('Quill Gate','all versions','')],$snap([$record]))),1);
$ok('a-branch-written-another-way-is-there',cdca_version_gaps([$row('Quill Gate 16.1.x','16.1.0 through 16.1.5',''),...$rows],$snap([$record]))===[$row('Quill Gate 16.1.x','16.1.0 through 16.1.5',''),...$rows]);
$ok('a-list-gives-only-what-is-missing',$see($rows,$snap([$source('vendor_advisory','Quill Gate: affected 21.0.0, 17.5.0, 15.1.0.','Record',true)]))[2],['Quill Gate','15.1.0','']);
$ok('words-beside-the-record-add-no-row',cdca_version_gaps($rows,$snap([$source('vendor_advisory','Quill Gate: affected 16.1.0 and later 16.x releases.')]))===$rows);
$ok('no-table-stays-none',cdca_version_gaps([],$snap([$record])),[]);

// Two official texts about the same release.
$open=[$row('Quill Gate 9.0.x','9.0.0-M1 through 9.0.81','')];$dispute='Sources disagree: 9.0.81 is named as affected and as fixed';
$fixed=static fn(string $t)=>$see($open,$snap([$source('vendor_advisory','Affected: 9.0.0-M1 through 9.0.81.','Record',true),$source('nvd',$t)]))[0][2];
foreach(['Users are recommended to upgrade to version 11.0.0-M12 onwards, 10.1.14 onwards or 9.0.81 onwards, which fix the issue.','The flaw was fixed in 9.0.81.'] as $i=>$t){$ok("the-row-says-it-$i",$fixed($t),$dispute);}
foreach(['Quill Gate 9.0.0-M1 through 9.0.81 is affected.','Upgrade to a release later than 8.0. Affected: 9.0.81.','Upgrade to version 9.0.811.','Upgrade to version 9.0.81.1.','Updates to 9.0.81 and earlier are affected.','It was fixed in 9.0.82. Releases up to 9.0.81 are open.','Users should upgrade to fix a flaw that affects 9.0.81.'] as $i=>$t){$ok("no-dispute-$i",$fixed($t),'');}
$ok('a-dispute-is-no-release',cdca_version_fixes([$row('Quill Gate 9.0.x','through 9.0.81',$dispute),$row('Quill Gate 10.1.x','through 10.1.13','10.1.14')]),['10.1.14']);
$ok('a-named-fix-is-left-alone',cdca_version_gaps([$row('Quill Gate','through 9.0.81','9.0.82')],$snap([$source('nvd','Upgrade to version 9.0.81.')]))[0]['fixed'],'9.0.82');

// The bulletin names the releases in its title.
$unknown=[$row('Quill Press','affected, versions not named','see the advisory of Vates')];$text="Several vulnerabilities in Quill Press have been fixed.\nIf you are using Quill Press 5.1 and later, please upgrade to the latest version.";
$title=static fn(string $t,string $b=null)=>$see($unknown,$snap([$source('vendor_advisory',$b??$text,$t)],'Quill Press'))[0];
$ok('the-title-names-them',$title('[Important] Quill Press 9.3.3 / 9.0.13 / 8.8.9 Released (Security Update)'),['Quill Press','5.1 and later','9.3.3, 9.0.13, 8.8.9']);
$ok('one-release',$title('Quill Press 9.3.3 is now available','A vulnerability was fixed.'),['Quill Press','affected, versions not named','9.3.3']);
foreach(['Quill Press 9.3.3 advisory','Ink Press 9.3.3 Released','Quill Press Cloud 9.3.3 Released','Vulnerability in Quill Press 9.3.3'] as $i=>$t){$ok("another-title-$i",$title($t),array_values($unknown[0]));}
$ok('a-release-without-a-fix-of-flaws',$title('Quill Press 9.3.3 Released','New colours for the editor.'),array_values($unknown[0]));
$ok('not-from-another-page',cdca_version_gaps($unknown,$snap([$source('nvd',$text,'Quill Press 9.3.3 Released')],'Quill Press'))===$unknown);

// The fix stands in a document of the vendor.
$ok('a-document-is-no-release',cdca_version_gaps([$row('Quill Cloud','5.x','KB123456')],$snap([]))[0]['fixed'],'see KB123456 of Vates');
$kb=$snap([$source('vendor_advisory','Quill Cloud 3.0: fixed in KB123456. Quill Cloud 4.x: fixed in KB123456. Quill Base 9.0.x: affected (see advisory for remediation).')]);
$ok('where-to-look',array_column(cdca_version_gaps([$row('Quill Cloud','3.0, 4.x',''),$row('Quill Base','9.0.x',''),$row('Quill Cloud','3.0, 5.x','')],$kb),'fixed'),['No fix named, see KB123456 of Vates','No fix named, see the advisory of Vates','']);
$ok('nor-are-these-releases',cdca_version_fixes([$row('Quill Cloud','3.0','No fix named, see KB123456 of Vates'),$row('Quill Cloud','5.x','Async patch to 8.0 U3n'),$row('Quill Base','8.0','8.0 U3n')]),['8.0 U3n']);

// Approved before the rules came: the table that was approved.
$store=new class {public string $p='c2_';public int $now=1000;public string $status='approved';public int $at=900;public object $db;function now(){return $this->now;}};
$store->db=new class($store){public function __construct(private object $s){}public function prepare($q,...$a){return $q;}public function get_var($q){return str_contains($q,'SELECT status')?$this->s->status:$this->s->at;}};
$ok('the-day-is-kept-once',[cdca_version_rules($store,1),$GLOBALS['options']['cdca_version_rules_since']],[1,1000]);$store->now=5000;
$ok('approved-later',[($store->at=1200)?cdca_version_rules($store,1):0,$GLOBALS['options']['cdca_version_rules_since']],[2,1000]);$store->at=900;$store->status='draft_ready';$ok('a-draft-has-the-present-rules',cdca_version_rules($store,1),2);
echo json_encode(['status'=>'PASS','checks'=>$n]),"\n";
