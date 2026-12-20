<?php
declare(strict_types=1);
defined('ABSPATH') || exit;

final class CDCA_C2_Input {
    /** Operator prepares reviewed aliases; source content is only read, never enriched here. */
    public static function build(array $job,array $legacy,CDCA_C2_Config $config,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts,string $snapshotId,int $now,array $annotations=[]): stdClass {
        if($schema->protocol()==='2.5'){return CDCA_C2_Group::build($job,$legacy,$config,$schema,$facts,$snapshotId,$now,$annotations);}
        if($schema->protocol()==='2.4'){return CDCA_C2_Story_Input::build($job,$legacy,$config,$schema,$facts,$snapshotId,$now,$annotations);}
        if($schema->protocol()==='2.3'){require_once __DIR__.'/input31.php';return CDCA_C2_Input31::build($job,$legacy,$config,$schema,$facts,$snapshotId,$now,$annotations);}
        if($schema->protocol()==='2.2'){require_once __DIR__.'/article-input.php';return CDCA_C2_Article_Input::build($job,$legacy,$config,$schema,$facts,$snapshotId,$now,$annotations);}
        CDCA_C2_Error::need(!(int)$job['is_test']&&$job['status']==='queued'&&($legacy['sufficiency']['generation_allowed']??false)===true,'EVIDENCE_INSUFFICIENT');
        CDCA_C2_Error::need(isset($legacy['c2_scope']),'EVIDENCE_INSUFFICIENT');
        $snapshot=(new CDCA_C2_Snapshot($schema,$facts))->project($legacy,$snapshotId,$now,$annotations);
        $guidance=array_values(array_unique(array_merge($legacy['editorial_guidance'],[
            'Explain the supplied issue in plain language.',
            'Use only the supplied evidence; do not browse or execute anything.',
            'Attribute known exploitation only to the supplied CISA KEV record.',
            'Attribute affected versions, fixes and any workaround only to retrieved bulletins from vendors.',
            'Attribute the vulnerability description only to supplied NVD records or retrieved bulletins from vendors.',
            'Label the hypothetical scenario as an illustration and add no new facts.'
        ])));$subject=$legacy['evidence']['subject'];
        // Guidance is not a new evidence source. Lack of a binding here does not authorize a fact in a result.
        $facts->checkField($subject,$snapshot->fact_ledger);
        foreach($guidance as $text){$facts->checkField($text,$snapshot->fact_ledger);}
        $brief=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-worker-brief/2.1','derived_from_schema'=>$legacy['schema'],'language'=>'en','article_type'=>$legacy['template'],'subject'=>$subject,'editorial_guidance'=>$guidance,'target'=>$legacy['c2_scope']['target'],'allowed_format'=>$legacy['sufficiency']['allowed_format'],'gate'=>['generation_allowed'=>true,'human_review_required'=>true,'scope_approved'=>true],'required_sections'=>$legacy['sufficiency']['allowed_format']==='news_explained'?['what_happened','in_practice','who_is_affected','what_to_do','uncertainties']:['confirmed_facts','technical_analysis','recommendations','uncertainties'],'policy'=>['no_tools'=>true,'no_browsing'=>true,'no_execution'=>true,'no_automatic_publication'=>true,'no_quotes'=>true,'no_new_facts'=>true,'illustration_enabled'=>false]]);
        return CDCA_C2_JSON::object(['job_id'=>(int)$job['id'],'revision'=>(int)$job['revision'],'brief'=>$brief,'evidence_snapshot'=>$snapshot,'evidence_sha256'=>CDCA_C2_JSON::hash($snapshot),'generation'=>['allowed_models'=>$config->models(),'parameters'=>['num_ctx'=>16384,'temperature'=>in_array($legacy['template'],['news','vulnerability'],true)?0.3:0.5,'max_output_tokens'=>2048],'max_calls'=>6,'call_timeout_seconds'=>90,'total_generation_seconds'=>840,'stages'=>['plan','draft','verify']]]);
    }
}
