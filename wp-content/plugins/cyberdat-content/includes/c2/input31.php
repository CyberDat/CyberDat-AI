<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/article-input.php';require_once __DIR__.'/context31.php';
/** Stage A consumes an operator-reviewed frozen plan. Automatic admission/source expansion is Stage B. */
final class CDCA_C2_Input31 {
    public static function cwes(stdClass $s): array {
        $roles=[];foreach($s->sources as $src){$roles[$src->id]=$src->role;}$out=[];
        foreach($s->fact_ledger as $f){if($f->kind!=='cwe'){continue;}foreach($f->locations as $l){if(in_array($roles[$l->source_id]??'',isset($s->derivation_policy)?['cisa_kev','nvd','vendor_advisory']:['cisa_kev','nvd'],true)){if(!in_array($f->canonical,$out,true)){$out[]=$f->canonical;}break;}}}return $out;
    }
    public static function sourceRole(string $source,string $legacyRole): string {return in_array($source,['cisa-advisories','cert-eu'],true)?'cert_advisory':$legacyRole;}
    /** Same source-origin/independence rule as the unmodified contract reference. */
    public static function reports(stdClass $snapshot,?array $registry=null): array {
        $registry??=json_decode(file_get_contents(dirname(__DIR__,2).'/resources/c2/v31/source-domains.json'),true,32,JSON_THROW_ON_ERROR);$entries=array_column($registry['entries'],null,'id');$reports=[];$groups=[];
        foreach($snapshot->sources as $s){$o=$s->origin??null;if(!$o||$s->role==='cyberdat_context'){continue;}$entry=$entries[$o->registry_entry]??$registry['offline_roles'][$o->registry_entry]??null;
            // A record of the CVE Program speaks for the vendor that is its own CNA, and for nobody else.
            if(($entry['role']??'')==='cve_record'&&isset($s->cna_record)&&isset($snapshot->scope->target->vendor)){require_once __DIR__.'/cna.php';$owner=CDCA_C2_CNA::owner($s->cna_record->org_id,$snapshot->scope->target->vendor);CDCA_C2_Error::need($owner!==null,'SOURCE_ORIGIN_INVALID');$entry=['independence_group'=>$owner['independence_group'],'role'=>'vendor_advisory'];}
            CDCA_C2_Error::need($entry!==null&&$entry['independence_group']===$o->independence_group&&$entry['role']===$s->role,'SOURCE_ORIGIN_INVALID');
            if(!$o->reviewed||!$o->original_reporting||$o->derived_from_report_ids||$s->content_truncated!==false){continue;}
            if(in_array($o->independence_group,$groups,true)||in_array($o->report_id,$reports,true)){continue;}$groups[]=$o->independence_group;$reports[]=$o->report_id;
        }return $reports;
    }
    public static function validateBrief(stdClass $input): void {
        $b=$input->brief;$s=$input->evidence_snapshot;CDCA_C2_Error::need($b->cwes===$s->cwes&&$s->cwes===self::cwes($s),'KEY_FACT_CWE_MISMATCH');
        CDCA_C2_Error::need($s->topic->primary_cve===$s->scope->target->cve&&$s->topic->product===$s->scope->target->product,'TARGET_MISMATCH');
        foreach(['topic','admission'] as $k){CDCA_C2_Error::need(CDCA_C2_JSON::hash($b->{$k})===CDCA_C2_JSON::hash($s->{$k}),'INPUT_CHANGED');}
        CDCA_C2_Error::need($b->context_release_id===CDCA_C2_Context31::RELEASE&&$b->context_release_sha256===CDCA_C2_Context31::MANIFEST_SHA256,'CONTEXT_INTEGRITY');
    }
    public static function support(stdClass $s,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts): void {
        $schema->validate('article-support.schema.json',$s->article_support);CDCA_C2_Error::need(self::reports($s)===$s->admission->independent_report_ids,'SOURCE_ORIGIN_INVALID');CDCA_C2_Context31::validate($s);CDCA_C2_Error::need($s->cwes===self::cwes($s),'KEY_FACT_CWE_MISMATCH');
        $sources=[];foreach($s->sources as $source){$sources[$source->id]=$source;}
        $ids=[];foreach(['paragraph_support','why_support','attack_step_support','affected_rows','how_to_check_support','action_support'] as $group){foreach($s->article_support->{$group} as $u){
            $src=$sources[$u->source_id]??null;CDCA_C2_Error::need($src!==null&&!array_diff($u->fragment_ids,array_map(static fn($f)=>$f->id,$src->fragments)),'SUPPORT_UNKNOWN');
            if(isset($u->id)){CDCA_C2_Error::need(!isset($ids[$u->id]),'SUPPORT_UNKNOWN');$ids[$u->id]=true;}
            if(in_array($group,['affected_rows','action_support'],true)){CDCA_C2_Error::need($src->role==='vendor_advisory','ATTRIBUTION_ROLE');}
        }}
        foreach(['why','check','action'] as $k){$group=['why'=>'why_support','check'=>'how_to_check_support','action'=>'action_support'][$k];CDCA_C2_Error::need(!array_diff($s->admission->{$k.'_support'},array_map(static fn($u)=>$u->id,$s->article_support->{$group})),'SUPPORT_UNKNOWN');}
        CDCA_C2_Error::need($s->admission->reviewed_by_editor===true,'EVIDENCE_INSUFFICIENT');
        if($s->admission->decision==='article'){CDCA_C2_Error::need(count(array_unique($s->admission->independent_report_ids))>=2&&$s->admission->reason_codes&&!$s->admission->downgrade_codes&&$s->admission->why_support&&$s->admission->check_support&&$s->admission->action_support&&count($s->article_support->paragraph_support)>=2,'FORMAT_GATE');}
    }
    public static function build(array $job,array $legacy,CDCA_C2_Config $config,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts,string $id,int $now,array $annotations): stdClass {
        CDCA_C2_Error::need(($legacy['template']??'')==='news','FORMAT_GATE');
        CDCA_C2_Error::need(isset($legacy['c2_plan31'])&&is_array($legacy['c2_plan31']),'FORMAT_GATE');$plan=$legacy['c2_plan31'];
        // Existing topic-selection/enrichment first. No additional HTTP, automatic admission or source discovery.
        $input=CDCA_C2_Input::build($job,$legacy,$config,new CDCA_C2_Schema(),$facts,$id,$now,$annotations);$s=$input->evidence_snapshot;
        $s->schema='cyberdat-content-evidence/2.3';$s->facts_policy='c2-facts/7';$s->context_revision='c2-context/2';$s->context_release_id=CDCA_C2_Context31::RELEASE;$s->context_release_sha256=CDCA_C2_Context31::MANIFEST_SHA256;
        foreach(['topic','admission','article_support'] as $k){CDCA_C2_Error::need(isset($plan[$k]),'FORMAT_GATE');$s->{$k}=CDCA_C2_JSON::object($plan[$k]);}
        foreach($s->sources as $index=>$src){$src->role=self::sourceRole($legacy['evidence']['sources'][$index]['source']??'',$src->role);CDCA_C2_Error::need(isset($plan['origins'][$src->id]),'SUPPORT_UNKNOWN');$src->origin=CDCA_C2_JSON::object($plan['origins'][$src->id]);$src->retrieval_provenance=null;if(isset($src->vendor_bulletin)){$src->vendor_bulletin->domain_policy_revision='c2-source-domains/1';}}
        CDCA_C2_Context31::append($s,$s->article_support->context_key,$facts);$s->cwes=self::cwes($s);$schema->validate('snapshot.schema.json',$s);self::support($s,$schema,$facts);
        $b=$input->brief;$b->schema='cyberdat-content-worker-brief/2.3';$b->document_revision='4';$b->context_revision='c2-context/2';$b->context_release_id=$s->context_release_id;$b->context_release_sha256=$s->context_release_sha256;$b->topic=$s->topic;$b->admission=$s->admission;$b->cwes=$s->cwes;
        $b->allowed_format=$s->admission->decision==='article'?'news_explained':'news_brief';CDCA_C2_Error::need($s->admission->decision!=='editor_review','FORMAT_GATE');$b->required_sections=['why_it_matters','what_happened','how_to_check','what_to_do','unknowns','about_product'];$b->policy->illustration_enabled=true;
        $b->editorial_guidance=['Use only supplied evidence and approved context.','Explain why the supplied issue matters in plain language.','Keep approved context separate from claims about the issue.','Use source markers and bind every protected fact.','Describe unknowns as limits of the supplied sources.','Upload illustrations separately after accepted text; do not publish.'];$input->evidence_sha256=CDCA_C2_JSON::hash($s);self::validateBrief($input);return $input;
    }
}
