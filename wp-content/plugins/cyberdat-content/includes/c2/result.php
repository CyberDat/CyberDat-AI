<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

require_once __DIR__.'/investigation.php';
require_once __DIR__.'/page.php';
/** No unvalidated document is returned to the persistence layer. */
final class CDCA_C2_Result {
    public static function validate(stdClass $r,stdClass $input,string $inputHash,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts,int $now,array $secrets=[]): stdClass {
        $run=static fn()=>self::validateScoped($r,$input,$inputHash,$schema,$facts,$now,$secrets);return $schema->protocol()==='2.5'?CDCA_C2_Facts::groupScope($run):$run();
    }
    private static function validateScoped(stdClass $r,stdClass $input,string $inputHash,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts,int $now,array $secrets=[]):stdClass {
        $schema->validate('result.schema.json',$r);
        CDCA_C2_Error::need(hash_equals($inputHash,$r->input_sha256)&&hash_equals($input->evidence_sha256,$r->evidence_sha256)&&hash_equals(CDCA_C2_JSON::hash($input->evidence_snapshot),$input->evidence_sha256),'INPUT_CHANGED');
        CDCA_C2_Error::need($input->brief->gate->generation_allowed===true&&$input->brief->gate->scope_approved===true,'EVIDENCE_INSUFFICIENT');
        if($schema->protocol()==='2.5'&&CDCA_C2_Page::is($r->document)){
            CDCA_C2_Error::need(strlen(CDCA_C2_JSON::canonical($r->document))<=CDCA_C2_Limits::get('document_bytes'),'RESULT_TOO_LARGE');CDCA_C2_Image::assertInertResult($r,$secrets);
            if(CDCA_C2_Investigation::is($input)){CDCA_C2_Investigation::input($input);}else{CDCA_C2_Group::validate($input);}
            return CDCA_C2_Page::result($r,$input,$now);
        }
        $investigation=$schema->protocol()==='2.5'&&CDCA_C2_Investigation::is($input);CDCA_C2_Error::need($investigation===(($r->document->schema??'')===CDCA_C2_Investigation::DOCUMENT),'TARGET_MISMATCH');
        if($investigation){
            CDCA_C2_Investigation::provenance($r->provenance,$input->generation,$now);CDCA_C2_Error::need(strlen(CDCA_C2_JSON::canonical($r->document))<=CDCA_C2_Limits::get('document_bytes'),'RESULT_TOO_LARGE');
            CDCA_C2_Image::assertInertResult($r,$secrets);CDCA_C2_Investigation::document($r->document,$input);
            return CDCA_C2_JSON::object(['policy'=>$schema->factsPolicy(),'schema_valid'=>true,'input_hash_match'=>true,'facts_valid'=>true,'no_active_content'=>true,'credentials_absent'=>true,'violations'=>[]]);
        }
        if(in_array($schema->protocol(),['2.4','2.5'],true)){self::storyProvenance($r->provenance,$input->generation,$now,...(CDCA_C2_Story_Rules::applies($input->evidence_snapshot)?[CDCA_C2_Story_Rules::coverRepairs(),CDCA_C2_Story_Rules::repairs()]:[]));}else{self::provenance($r->provenance,$input->generation,$now);}
        $doc=$r->document;
        if(in_array($schema->protocol(),['2.4','2.5'],true)){
            CDCA_C2_Error::need(strlen(CDCA_C2_JSON::canonical($doc))<=CDCA_C2_Limits::get('document_bytes'),'RESULT_TOO_LARGE');
            if($schema->protocol()==='2.5'){CDCA_C2_Group::validate($input);CDCA_C2_Group::document($r,$input);}else{CDCA_C2_Story_Input::validate($input);}CDCA_C2_Image::assertInertResult($r,$secrets);CDCA_C2_Story::validate($r,$input,$facts);
            return CDCA_C2_JSON::object(['policy'=>$schema->factsPolicy(),'schema_valid'=>true,'input_hash_match'=>true,'facts_valid'=>true,'no_active_content'=>true,'credentials_absent'=>true,'violations'=>[]]);
        }
        if($schema->protocol()==='2.3'){
            require_once __DIR__.'/article31.php';CDCA_C2_Input31::validateBrief($input);CDCA_C2_Error::need($doc->format===$input->brief->allowed_format,'FORMAT_GATE');CDCA_C2_Error::need(strlen(CDCA_C2_JSON::canonical($doc))<=CDCA_C2_Limits::get('document_bytes'),'RESULT_TOO_LARGE');
            CDCA_C2_Image::assertInertResult($r,$secrets);CDCA_C2_Article31::validate($doc,$input->evidence_snapshot,$facts);
            return CDCA_C2_JSON::object(['policy'=>'c2-facts/7','schema_valid'=>true,'input_hash_match'=>true,'facts_valid'=>true,'no_active_content'=>true,'credentials_absent'=>true,'violations'=>[]]);
        }
        if($schema->protocol()==='2.2'){
            require_once __DIR__.'/article-policy.php';
            CDCA_C2_Error::need($doc->format===$input->brief->allowed_format,'FORMAT_GATE');
            CDCA_C2_Error::need(strlen(CDCA_C2_JSON::canonical($doc))<=CDCA_C2_Limits::get('document_bytes'),'RESULT_TOO_LARGE');
            $visit=static function($v)use(&$visit,$secrets): void {if(is_string($v)){foreach($secrets as $s){CDCA_C2_Error::need(!is_string($s)||$s===''||!str_contains($v,$s),'CREDENTIAL_LIKE_TEXT');}CDCA_C2_Error::need(!preg_match('/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\bBearer\s+[\"\x27]?(?:(?=\S*\d)[\w.~+\/=-]{16,}|[\w.~+\/=-]{32,})/iu',$v),'CREDENTIAL_LIKE_TEXT');}elseif(is_array($v)||is_object($v)){foreach($v as $x){$visit($x);}}};$visit($r);
            CDCA_C2_Article::validate($doc,$input->evidence_snapshot,$facts);
            return CDCA_C2_JSON::object(['policy'=>'c2-facts/6','schema_valid'=>true,'input_hash_match'=>true,'facts_valid'=>true,'no_active_content'=>true,'credentials_absent'=>true,'violations'=>[]]);
        }

        CDCA_C2_Error::need($doc->format===$input->brief->allowed_format&&array_map(static fn($s)=>$s->id,$doc->sections)===$input->brief->required_sections,'EVIDENCE_INSUFFICIENT');
        CDCA_C2_Error::need(strlen(CDCA_C2_JSON::canonical($doc))<=CDCA_C2_Limits::get('document_bytes'),'RESULT_TOO_LARGE');
        CDCA_C2_Error::need(!str_contains($doc->title,"\n")&&!str_contains($doc->title,"\t"),'ACTIVE_CONTENT');
        CDCA_C2_Error::need(($doc->illustration_prompt??null)===null,'ILLUSTRATION_DISABLED');
        // Inspect all result strings, including telemetry; never put a match into an exception.
        $visit=static function($v)use(&$visit,$secrets): void {
            if(is_string($v)){
                foreach($secrets as $s){CDCA_C2_Error::need(!is_string($s)||$s===''||!str_contains($v,$s),'CREDENTIAL_LIKE_TEXT');}
                CDCA_C2_Error::need(!preg_match('/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\bBearer\s+[\"\x27]?(?:(?=\S*\d)[\w.~+\/=-]{16,}|[\w.~+\/=-]{32,})/iu',$v),'CREDENTIAL_LIKE_TEXT');
            }elseif(is_array($v)||is_object($v)){foreach($v as $x){$visit($x);}}
        };
        $visit($r);
        $facts->checkDocument($doc,$input->evidence_snapshot->fact_ledger);
        $sources=[];$fragments=[];
        foreach($input->evidence_snapshot->sources as $s){$sources[$s->id]=$s;foreach($s->fragments as $f){$fragments[$f->id]=$s->id;}}
        $used=[];
        foreach($doc->sources as $s){
            CDCA_C2_Error::need(isset($sources[$s->source_id])&&!isset($used[$s->source_id]),'UNBOUND_FACT');$used[$s->source_id]=$s;
            foreach($s->fragment_ids as $id){CDCA_C2_Error::need(($fragments[$id]??null)===$s->source_id,'UNBOUND_FACT');}
        }
        $ledger=[];foreach($input->evidence_snapshot->fact_ledger as $f){$ledger[$f->id]=$f;}
        foreach($doc->fact_bindings as $b){
            CDCA_C2_Error::need(isset($ledger[$b->fact_id]),'UNBOUND_FACT');
            $supported=false;foreach($ledger[$b->fact_id]->locations as $location){if(isset($used[$location->source_id])){$supported=true;break;}}CDCA_C2_Error::need($supported,'UNBOUND_FACT');
        }
        foreach($doc->attributions as $a){
            $source=$sources[$a->source_id]??null;$known=$source!==null&&isset($used[$a->source_id]);$texts=[];$all=$known;
            foreach($a->fragment_ids as $id){$all=$all&&(($fragments[$id]??null)===$a->source_id)&&in_array($id,$used[$a->source_id]->fragment_ids??[],true);if($source){foreach($source->fragments as $f){if($f->id===$id){$texts[]=$f->locator.' '.$f->text;}}}}
            $text=implode("\n",$texts);$pattern=['exploitation'=>'/exploit|catalog/i','affected_versions'=>'/affect|vulnerab|version/i','fix'=>'/fix|update|patch|install|recommend/i','workaround'=>'/workaround/i','vulnerability_description'=>'/vulnerab|issue|CVE-/i'][$a->claim];
            $v=['claim'=>$a->claim,'role'=>$source->role??'','source_in_snapshot'=>$known,'fragment_cited'=>$all,'target_scope'=>true,'active_kev'=>($source->role??'')==='cisa_kev','vendor_text_received'=>isset($source->vendor_bulletin),'explicit_passage'=>$text!==''&&preg_match($pattern,$text)===1];
            CDCA_C2_Error::need(CDCA_C2_Scope::attribution($v)==='PASS','EVIDENCE_INSUFFICIENT');
        }
        if($doc->format==='news_explained'){
            $vendor=array_filter($input->evidence_snapshot->sources,static fn($s)=>$s->role==='vendor_advisory'&&isset($s->vendor_bulletin)&&$s->content_truncated===false);
            CDCA_C2_Error::need((bool)$vendor&&str_starts_with($doc->sections[1]->body,'Illustration: '),'EVIDENCE_INSUFFICIENT');
            foreach(['/sections/0/body'=>'vulnerability_description','/sections/2/body'=>'affected_versions','/sections/3/body'=>'fix'] as $field=>$claim){CDCA_C2_Error::need((bool)array_filter($doc->attributions,static fn($a)=>$a->field===$field&&$a->claim===$claim),'EVIDENCE_INSUFFICIENT');}
        }
        return CDCA_C2_JSON::object(['policy'=>'c2-facts/5','schema_valid'=>true,'input_hash_match'=>true,'facts_valid'=>true,'no_active_content'=>true,'credentials_absent'=>true,'violations'=>[]]);
    }
    private static function storyProvenance(stdClass $p,stdClass $g,int $now,int $coverRepairs=0,?int $mostRepairs=null): void {
        $cover=array_values(array_filter($p->calls,static fn($c)=>isset($c->scope)));$end=$p->calls[array_key_last($p->calls)]??null;CDCA_C2_Error::need(count($cover)<=$coverRepairs&&!array_filter($cover,static fn($c)=>$c->stage!=='repair'||$c!==$end),'REPAIR_LIMIT');
        $repairs=array_values(array_filter($p->calls,static fn($c)=>$c->stage==='repair'&&!isset($c->scope)));
        CDCA_C2_Error::need(count($repairs)<=($mostRepairs??CDCA_C2_Story::data('story-policy')['repair_calls']),'REPAIR_LIMIT');
        CDCA_C2_Error::need($p->scenario->path==='model'||(count($repairs)===2&&count($p->scenario->repair_failures)===2),'INVALID_PROVENANCE');
        $scenarioModels=[];
        CDCA_C2_Error::need(count($p->calls)<=$g->max_calls,'INVALID_PROVENANCE');
        $base=unserialize(serialize($p));$base->calls=[];$seenRepair=false;$duration=0;$tin=0;$tout=0;$known=true;
        foreach($p->calls as $i=>$c){
            CDCA_C2_Error::need($c->index===$i+1&&$c->role===$c->stage,'INVALID_PROVENANCE');$duration+=$c->duration_ms;
            if($c->tokens->input===null){$known=false;}else{$tin+=$c->tokens->input;$tout+=$c->tokens->output;CDCA_C2_Error::need($c->tokens->input<=$g->parameters->num_ctx&&$c->tokens->output<=$g->parameters->max_output_tokens,'INVALID_PROVENANCE');}
            if($c->stage==='scenario'){
                $before=$p->calls[$i-1]??null;
                $after=$p->calls[$i+1]??null;
                $params=clone $g->parameters;
                $params->temperature=$c->parameters->temperature;
                CDCA_C2_Error::need(!$seenRepair && $before?->stage==='draft' && $after?->stage==='verify'
                    && $c->outcome==='ok' && $c->model===$before->model && $c->model===$after->model
                    && $c->model_digest===$before->model_digest && $c->parameters==$params,'INVALID_PROVENANCE');
                $scenarioModels[$c->model]=true;
                continue;
            }
            if($c->stage==='repair'){$seenRepair=true;CDCA_C2_Error::need(($p->scenario->path==='template_fallback'||isset($c->scope)||$i<count($p->calls)-1||$c->outcome==='ok')&&$c->model===$p->model&&$c->model_digest===$p->model_digest&&CDCA_C2_JSON::canonical($c->parameters)===CDCA_C2_JSON::canonical($g->parameters),'INVALID_PROVENANCE');}
            else{CDCA_C2_Error::need(!$seenRepair,'INVALID_PROVENANCE');$call=clone $c;$call->index=count($base->calls)+1;$base->calls[]=$call;}
        }
        CDCA_C2_Error::need($duration<=$p->duration_ms+1000,'INVALID_PROVENANCE');
        CDCA_C2_Error::need($known?($p->tokens->input===$tin&&$p->tokens->output===$tout&&$p->tokens->unavailable_reason===null):($p->tokens->input===null&&$p->tokens->output===null&&$p->tokens->unavailable_reason==='not_reported'),'INVALID_PROVENANCE');
        CDCA_C2_Error::need(!$scenarioModels||isset($scenarioModels[$p->model]),'INVALID_PROVENANCE');
        $knownBase=true;$bi=0;$bo=0;foreach($base->calls as $c){if($c->tokens->input===null){$knownBase=false;}else{$bi+=$c->tokens->input;$bo+=$c->tokens->output;}}
        $base->tokens=CDCA_C2_JSON::object(['input'=>$knownBase?$bi:null,'output'=>$knownBase?$bo:null,'unavailable_reason'=>$knownBase?null:'not_reported']);
        self::provenance($base,$g,$now);
    }
    private static function provenance(stdClass $p,stdClass $g,int $now): void {
        $models=[];foreach($g->allowed_models as $m){$models[$m->name]=$m;}
        CDCA_C2_Error::need(isset($models[$p->model])&&hash_equals($models[$p->model]->digest,$p->model_digest),'MODEL_NOT_ALLOWED');
        CDCA_C2_Error::need(CDCA_C2_JSON::canonical($p->parameters)===CDCA_C2_JSON::canonical($g->parameters),'INVALID_PROVENANCE');
        $start=strtotime($p->started_at);$end=strtotime($p->completed_at);
        CDCA_C2_Error::need($start!==false&&$end!==false&&$start<=$end&&abs(($end-$start)*1000-$p->duration_ms)<=5000&&abs($now-$end)<=300,'INVALID_PROVENANCE');
        $calls=$p->calls;$last=array_slice($calls,-3);$duration=0;$tin=0;$tout=0;$known=true;
        foreach($calls as $i=>$c){
            CDCA_C2_Error::need($c->index===$i+1&&isset($models[$c->model])&&hash_equals($models[$c->model]->digest,$c->model_digest)&&CDCA_C2_JSON::canonical($c->parameters)===CDCA_C2_JSON::canonical($g->parameters),'INVALID_PROVENANCE');
            $duration+=$c->duration_ms;
            if($c->tokens->input===null){$known=false;}else{
                CDCA_C2_Error::need($c->tokens->input<=$g->parameters->num_ctx&&$c->tokens->output<=$g->parameters->max_output_tokens,'INVALID_PROVENANCE');$tin+=$c->tokens->input;$tout+=$c->tokens->output;
            }
        }
        foreach(['plan','draft','verify'] as $i=>$stage){$c=$last[$i];CDCA_C2_Error::need($c->stage===$stage&&$c->outcome==='ok'&&$c->model===$p->model&&$c->model_digest===$p->model_digest,'INVALID_PROVENANCE');}
        $primary=$g->allowed_models[0]->name;$backup=$g->allowed_models[1]->name;
        if($p->model===$primary){CDCA_C2_Error::need(count($calls)===3&&$p->fallback_reason===null,'INVALID_PROVENANCE');}
        else{
            CDCA_C2_Error::need($p->model===$backup&&count($calls)>3&&$p->fallback_reason!==null,'INVALID_PROVENANCE');
            $prior=array_slice($calls,0,-3);$stages=['plan','draft','verify'];
            foreach($prior as $i=>$c){CDCA_C2_Error::need($c->model===$primary&&$c->stage===$stages[$i]&&($i===count($prior)-1||$c->outcome==='ok'),'INVALID_PROVENANCE');}
            $reason=['primary_unavailable'=>'unavailable','primary_timeout'=>'timeout','primary_invalid_json'=>'invalid_json'];
            CDCA_C2_Error::need(end($prior)->outcome===($reason[$p->fallback_reason]??null),'INVALID_PROVENANCE');
        }
        CDCA_C2_Error::need($duration<=$p->duration_ms+1000,'INVALID_PROVENANCE');
        CDCA_C2_Error::need($known?($p->tokens->input===$tin&&$p->tokens->output===$tout&&$p->tokens->unavailable_reason===null):($p->tokens->input===null&&$p->tokens->output===null&&$p->tokens->unavailable_reason==='not_reported'),'INVALID_PROVENANCE');
    }
}
