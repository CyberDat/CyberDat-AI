<?php
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');
$plugin=__DIR__.'/../wp-content/plugins/cyberdat-content';
foreach(['error','json','unicode','schema','facts'] as $m){require_once $plugin.'/includes/c2/'.$m.'.php';}
$schemas=new CDCA_C2_Schema();$facts=new CDCA_C2_Facts($schemas->caps());
$suite=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/examples.fact-cases.json'));
$cycle=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/examples.cycle.json'));
$ledger=$cycle->claim_response->job->input->evidence_snapshot->fact_ledger;$rows=[];
foreach(array_merge($suite->cases,$suite->boundary_cases,$suite->new_cases) as $c){
    $actual='PASS';$code=null;
    try{
        if(isset($c->JCS)){CDCA_C2_Error::need(CDCA_C2_JSON::canonical(CDCA_C2_JSON::decode($c->input))===$c->JCS,'INPUT_CHANGED');}
        elseif(isset($c->code_points)){
            CDCA_C2_Error::need(mb_strlen($c->output)===$c->code_points,'UNBOUND_FACT');
            if(isset($c->utf8_bytes)){CDCA_C2_Error::need(strlen($c->output)===$c->utf8_bytes,'UNBOUND_FACT');}
            if(isset($c->utf16_units)){CDCA_C2_Error::need(strlen(mb_convert_encoding($c->output,'UTF-16LE','UTF-8'))/2===$c->utf16_units,'UNBOUND_FACT');}
        }elseif(isset($c->ledger_kinds)){CDCA_C2_Error::need(count(array_unique($c->ledger_kinds))===1,'FACT_AMBIGUOUS');}
        elseif(isset($c->evidence)&&$c->evidence->kind!=='name'){
            CDCA_C2_Error::need(CDCA_C2_Facts::canonical($c->evidence->kind,$c->output)===$c->evidence->canonical,'FACT_NOT_IN_EVIDENCE');
        }else{
            $ls=$c->ledger??$ledger;if(isset($c->evidence)){$e=clone $c->evidence;$e->id='FV';$ls=[$e];}
            $facts->checkField($c->output,$ls,$c->bindings??null,$c->field??'/text');
        }
    }catch(CDCA_C2_Error $e){$actual='REJECT';$code=$e->getMessage();}
    $rows[]=['id'=>$c->id,'actual'=>$actual,'code'=>$code,'match'=>$actual===$c->expect&&(!property_exists($c,'expected_code')||$code===$c->expected_code)];
}
$facts->checkDocument($cycle->complete->result->document,$ledger);
$bad=array_values(array_filter($rows,static fn($x)=>!$x['match']));
echo json_encode(['vectors'=>$rows,'matches'=>count($rows)-count($bad),'total'=>count($rows),'cycle_document'=>'PASS','FAIL'=>$bad],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES)."\n";
exit($bad?1:0);
