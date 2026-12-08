<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/article-policy.php';

/** Operator-reviewed support plan extends the existing scope review, never a worker field. */
final class CDCA_C2_Article_Input {
    public static function support(stdClass $snapshot,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts): void {
        $schema->validate('article-support.schema.json',$snapshot->article_support);CDCA_C2_Context::validate($snapshot);$support=$snapshot->article_support;$sources=[];$ids=[];
        foreach($snapshot->sources as $s){$sources[$s->id]=$s;}
        $lookup=static function(stdClass $u,array $roles)use($sources,$snapshot): array {
            $s=$sources[$u->source_id]??null;CDCA_C2_Error::need($s!==null&&in_array($s->role,$roles,true),'ATTRIBUTION_ROLE');$texts=[];$seen=[];
            foreach($u->fragment_ids as $id){$found=false;foreach($s->fragments as $f){if($f->id===$id){CDCA_C2_Error::need(!isset($seen[$id]),'SUPPORT_UNKNOWN');$seen[$id]=true;$texts[]=$f->text;$found=true;break;}}CDCA_C2_Error::need($found,'SUPPORT_UNKNOWN');}
            $text=implode("\n",$texts);$cves=CDCA_C2_Scope::cves($text);CDCA_C2_Error::need(!$cves||$cves===[$snapshot->scope->target->cve],'TARGET_MISMATCH');
            if($s->role==='vendor_advisory'){CDCA_C2_Error::need(isset($s->vendor_bulletin)&&$s->vendor_bulletin->detector->finding_count===0&&$s->content_truncated===false,'ATTRIBUTION_ROLE');}return [$s,$text];
        };
        foreach($support->paragraph_support as $unit){$lookup($unit,['cisa_kev','nvd','vendor_advisory']);}
        foreach(['attack_step_support'=>['nvd','vendor_advisory'],'affected_rows'=>['vendor_advisory'],'how_to_check_support'=>['vendor_advisory','cyberdat_context'],'action_support'=>['vendor_advisory']] as $group=>$roles){foreach($support->{$group} as $unit){CDCA_C2_Error::need(!isset($ids[$unit->id]),'SUPPORT_UNKNOWN');$ids[$unit->id]=true;[$source,$text]=$lookup($unit,$roles);
            if($group==='affected_rows'){foreach(['component','vulnerable','fixed'] as $cell){CDCA_C2_Error::need(str_contains($text,$unit->{$cell}),'AFFECTED_ROW_NOT_LITERAL');}}
            else{
                // Support-unit labels are reviewed input instructions, never extra ledger facts.
                // Check inert/PID text and bind explicit numeric atoms; name-marker grammar applies to rendered prose.
                CDCA_C2_Unicode::assertText($unit->text);CDCA_C2_Vendor::pid($unit->text);
                foreach($facts->discover($unit->text,$snapshot->fact_ledger) as $span){$found=false;foreach($snapshot->fact_ledger as $fact){if($fact->kind!==$span['kind']||$fact->canonical!==$span['canonical']){continue;}foreach($fact->locations as $loc){if($loc->source_id===$unit->source_id){foreach($unit->fragment_ids as $fid){foreach($source->fragments as $j=>$f){if($f->id===$fid&&str_contains($loc->pointer,'/fragments/'.$j.'/text')){$found=true;}}}}}}CDCA_C2_Error::need($found,'UNBOUND_FACT');}
            }
            if($source->role==='cyberdat_context'){foreach($unit->fragment_ids as $fid){CDCA_C2_Error::need(in_array($source->context_provenance->field_map->{$fid},['check_version','check_exposure','after_patching'],true),'CONTEXT_SCOPE_DENIED');}}
        }}
        foreach($support->omissions as $u){CDCA_C2_Error::need(!isset($ids[$u->id]),'SUPPORT_UNKNOWN');$ids[$u->id]=true;foreach($u->sources_reviewed as $sid){CDCA_C2_Error::need(isset($sources[$sid])&&$sources[$sid]->role!=='cyberdat_context','SUPPORT_UNKNOWN');}}
        $cloud=$support->context_key==='azure-api-management';CDCA_C2_Error::need($cloud?in_array($support->cloud_action_state,['stated','not_stated_in_frozen_vendor_sources'],true):$support->cloud_action_state==='not_cloud','CLOUD_ACTION_UNSUPPORTED');
        if($cloud){CDCA_C2_Error::need(($support->cloud_action_state==='stated')===(bool)$support->action_support,'CLOUD_ACTION_UNSUPPORTED');}
        foreach($support->allowed_cover_hints as $hint){$ok=match($hint){
            'exploited'=>(bool)array_filter($snapshot->sources,static fn($s)=>$s->role==='cisa_kev'),
            'versions'=>(bool)$support->affected_rows,
            'cloud'=>$cloud,
            'web'=>(bool)array_filter($snapshot->sources,static fn($s)=>$s->role==='cyberdat_context'&&(bool)array_filter($s->fragments,static fn($f)=>str_contains(strtolower($f->text),'web')||str_contains($f->text,'APIs'))),
            'logs'=>(bool)array_filter($support->how_to_check_support,static fn($u)=>preg_match('/\blogs?\b/i',implode(' ',array_map(static function($fid)use($sources,$u){foreach($sources[$u->source_id]->fragments as $f){if($f->id===$fid){return $f->text;}}return '';},$u->fragment_ids)))),
            'cvss'=>(bool)array_filter($snapshot->sources,static fn($s)=>in_array($s->role,['nvd','vendor_advisory'],true)&&(bool)array_filter($s->fragments,static fn($f)=>preg_match('/\bCVSS\b[^\n]*[0-9]/i',$f->text))),default=>false};CDCA_C2_Error::need($ok,'COVER_HINT_UNSUPPORTED');}
        if(in_array('news_explained',$support->allowed_formats,true)){CDCA_C2_Error::need(count($support->paragraph_support)>=2&&count($support->attack_step_support)>=3&&(bool)$support->affected_rows&&(bool)$support->how_to_check_support&&(bool)$support->action_support&&(bool)array_filter($snapshot->sources,static fn($s)=>$s->role==='vendor_advisory'&&isset($s->vendor_bulletin)),'FORMAT_GATE');}
    }
    public static function build(array $job,array $legacy,CDCA_C2_Config $config,CDCA_C2_Schema $schema,CDCA_C2_Facts $facts,string $snapshotId,int $now,array $annotations): stdClass {
        CDCA_C2_Error::need(($legacy['template']??'')==='news'&&isset($legacy['c2_article_support']),'FORMAT_GATE');
        // Reuse the exact v2.1 source scope projection first; it never edits the original brief.
        $oldSchema=new CDCA_C2_Schema();$input=CDCA_C2_Input::build($job,$legacy,$config,$oldSchema,$facts,$snapshotId,$now,$annotations);$snapshot=$input->evidence_snapshot;
        $snapshot->schema='cyberdat-content-evidence/2.2';$snapshot->facts_policy='c2-facts/6';$snapshot->context_revision='c2-context/1';$snapshot->article_support=CDCA_C2_JSON::object($legacy['c2_article_support']);
        CDCA_C2_Context::append($snapshot,$snapshot->article_support->context_key,$facts);$schema->validate('snapshot.schema.json',$snapshot);self::support($snapshot,$schema,$facts);
        $explained=in_array('news_explained',$snapshot->article_support->allowed_formats,true)&&$input->brief->allowed_format==='news_explained';$format=$explained?'news_explained':'news_brief';CDCA_C2_Error::need(in_array($format,$snapshot->article_support->allowed_formats,true),'FORMAT_GATE');
        $input->brief->schema='cyberdat-content-worker-brief/2.2';$input->brief->document_revision='3';$input->brief->context_revision='c2-context/1';$input->brief->allowed_format=$format;
        $input->brief->required_sections=$explained?['what_happened','attack_steps','affected_table','how_to_check','what_to_do','unknowns','about_product']:['what_happened','how_to_check','what_to_do','unknowns','about_product'];
        $input->brief->editorial_guidance=[
            'Explain why the supplied issue matters in plain language.',
            'Use only supplied evidence and approved context; do not browse or execute anything.',
            'Use source markers for claims and preserve their required roles.',
            'Use only documented steps and literal affected and fixed release cells.',
            'Describe unknowns as limits of the supplied sources.',
            'Keep general context separate from claims about the supplied issue.',
            'Separate multiple names with commas rather than joining them.',
            'Do not publish or generate an image.'
        ];
        $input->brief->policy->no_quotes=true;$input->evidence_sha256=CDCA_C2_JSON::hash($snapshot);
        foreach($input->brief->editorial_guidance as $text){$facts->checkField($text,$snapshot->fact_ledger);}
        return $input;
    }
}
