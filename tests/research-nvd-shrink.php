<?php
define('ABSPATH','test');require __DIR__.'/../wp-content/plugins/cyberdat-research/includes/registry.php';require __DIR__.'/../wp-content/plugins/cyberdat-research/includes/nvd-dual.php';
function wp_json_encode($v,$flags=0){return json_encode($v,$flags);}
class S{public $v=[];function get($k,$d=null){return $this->v[$k]??$d;}function put($k,$v){$this->v[$k]=$v;}function transaction($f){return $f();}function clear_nvd_stage($id){}function log($s,$c){}function nvd_certified_rows($p){foreach($p as $r){}}}
class V{public $requests=0,$fail=true;function __construct(public $store){}function page($q){$this->requests++;if($this->fail)throw new CDRA_Error('nvd_partial_page');return [['rows'=>[],'index'=>0,'count'=>0,'total'=>0],['status'=>200]];}function success($s,$r){}}
$s=new S();$s->put('nvd_dual',['schema'=>2,'metrics'=>[],'recent'=>[],'lanes'=>['fresh_modified'=>['checkpoint'=>100,'origin'=>100,'error'=>'nvd_partial_page','failures'=>9,'next_due'=>0,'window'=>['start'=>100,'end'=>200,'covered_until'=>100,'pending'=>[[100,200]],'working'=>['limit'=>62,'offset'=>186,'total'=>188,'pass'=>1,'parts'=>[],'identities'=>[],'restarts'=>0,'bytes'=>0],'verified_rows'=>0,'certificate_chain'=>'','certificates'=>[]]]]]);
$v=new V($s);cdra_nvd_dual_step($v,'fresh_modified');$l=$s->get('nvd_dual')['lanes']['fresh_modified'];if($l['checkpoint']!==100||$l['window']['working']['offset']!==0)throw new Exception('restart/checkpoint');$v->fail=false;cdra_nvd_dual_step($v,'fresh_modified');if($s->get('nvd_dual')['lanes']['fresh_modified']['checkpoint']!==200)throw new Exception('certification '.json_encode($s->get('nvd_dual')['lanes']['fresh_modified']));echo "PASS drift restart preserves checkpoint; full revalidation completes\n";

require __DIR__.'/../wp-content/plugins/cyberdat-research/includes/normalize.php';
$raw=['format'=>'NVD_CVE','version'=>'2.0','totalResults'=>38,'startIndex'=>186,'resultsPerPage'=>0,'vulnerabilities'=>[]];
try{cdra_nvd_page(json_encode($raw),['startIndex'=>186,'resultsPerPage'=>62]);throw new Exception('invalid page accepted');}catch(CDRA_Error $e){if($e->getMessage()!=='nvd_partial_page')throw $e;}
echo "PASS raw response: old offset 186 exceeds new total 38; strict parser rejects\n";

$root=$s->get('nvd_dual');$l=$root['lanes']['fresh_modified'];if($l['next_due']>time())throw new Exception('historical catchup delayed');
$now=time();$l['checkpoint']=$now-1800;$w=['pending'=>[],'covered_until'=>$now-600,'end'=>$now-600,'start'=>$now-1800,'verified_rows'=>0,'certificate_chain'=>'synthetic'];cdra_nvd_dual_finish($s,$root,'fresh_modified',$l,$w,$now);if($l['next_due']!==$now+7200)throw new Exception('fresh interval changed');echo "PASS historical windows continue automatically; current windows retain idle interval\n";
