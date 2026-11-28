<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

final class CDCA_C2_Input {
    /** Operator prepares reviewed aliases; source content is only read, never enriched here. */
    public static function build(array $job,array $legacy,CDCA_C2_Config $config,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts,string $snapshotId,int $now,array $annotations=[]): stdClass {
        CDCA_C2_Error::need(!(int)$job['is_test']&&$job['status']==='queued'&&($legacy['sufficiency']['generation_allowed']??false)===true,'EVIDENCE_INSUFFICIENT');
        $snapshot=(new CDCA_C2_Snapshot($schema,$facts))->project($legacy,$snapshotId,$now,$annotations);
        $guidance=$legacy['editorial_guidance'];$subject=$legacy['evidence']['subject'];
        // Guidance is not a new evidence source. Lack of a binding here does not authorize a fact in a result.
        $facts->checkField($subject,$snapshot->fact_ledger);
        foreach($guidance as $text){$facts->checkField($text,$snapshot->fact_ledger);}
        $brief=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-worker-brief/2.0','derived_from_schema'=>$legacy['schema'],'language'=>'en','article_type'=>$legacy['template'],'subject'=>$subject,'editorial_guidance'=>$guidance,'allowed_format'=>$legacy['sufficiency']['allowed_format'],'gate'=>['generation_allowed'=>true,'human_review_required'=>true,'scope_approved'=>true],'required_sections'=>['confirmed_facts','technical_analysis','recommendations','uncertainties'],'policy'=>['no_tools'=>true,'no_browsing'=>true,'no_execution'=>true,'no_automatic_publication'=>true,'no_quotes'=>true,'no_new_facts'=>true,'illustration_enabled'=>false]]);
        return CDCA_C2_JSON::object(['job_id'=>(int)$job['id'],'revision'=>(int)$job['revision'],'brief'=>$brief,'evidence_snapshot'=>$snapshot,'evidence_sha256'=>CDCA_C2_JSON::hash($snapshot),'generation'=>['allowed_models'=>$config->models(),'parameters'=>['num_ctx'=>16384,'temperature'=>in_array($legacy['template'],['news','vulnerability'],true)?0.3:0.5,'max_output_tokens'=>2048],'max_calls'=>6,'call_timeout_seconds'=>90,'total_generation_seconds'=>840,'stages'=>['plan','draft','verify']]]);
    }
}
