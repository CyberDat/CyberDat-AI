<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/context31.php';

/** Independent PHP implementation of c2-facts/7. No subprocess, network or worker PASS trust. */
final class CDCA_C2_Article31 {
    public const CLOUD_TEXT='Microsoft has not said whether customers need to act';
    public const BANNED=['a reader can compare','to determine if they are at risk','to determine whether they are at risk','to find out whether you are at risk','check the supplier','consult the supplier','refer to the supplier','users should remain vigilant','it is important to stay informed','this highlights the importance of','follow best practices','check the vendor website',"check the vendor's website"];
    private static function need(bool $ok,string $code): void {CDCA_C2_Error::need($ok,$code);}
    public static function leaves(stdClass $document): array {
        $skip=['schema','format','sources','attributions','fact_bindings','support_id','kind','status','template_hint'];$out=[];
        $visit=static function($v,string $p='')use(&$visit,&$out,$skip): void {
            if(is_string($v)){$out[$p]=$v;}elseif(is_array($v)){foreach($v as $i=>$x){$visit($x,$p.'/'.$i);}}
            elseif(is_object($v)){$keys=$p===''?['headline_hook','dek','tldr','key_facts','why_it_matters','related_cve','what_happened','attack_steps','affected_table','how_to_check','what_to_do','unknowns','about_product','cover']:($p==='/key_facts'?['cve','product','impact','fixed_in','cwe']:($p==='/cover'?['hook','scene_lines']:array_keys(get_object_vars($v))));foreach($keys as $k){if(property_exists($v,$k)&&!in_array($k,$skip,true)){$visit($v->{$k},$p.'/'.$k);}}}
        };$visit($document);return $out;
    }
    public static function sentences(string $t): array {
        $t=trim(preg_replace('/\[[0-9]+\]/','',$t));$cs=CDCA_C2_Unicode::chars($t);$a=0;$parts=[];$n=count($cs);
        foreach($cs as $i=>$c){if(!str_contains('.!?',$c)){continue;}$j=$i+1;while($j<$n&&preg_match('/\s/u',$cs[$j])){++$j;}
            if($j===$n||($j>$i+1&&preg_match('/\p{Lu}/u',$cs[$j]))){$part=trim(implode('',array_slice($cs,$a,$i+1-$a)));if($part!==''){$parts[]=$part;}$a=$j;}}
        $tail=trim(implode('',array_slice($cs,$a)));if($tail!==''){$parts[]=$tail;}return $parts;
    }
    public static function contextAllowed(string $field,string $claim,?string $contextField=null): bool {
        if(in_array($claim,['affected_versions','fix','workaround','impact','exploitation','cve_identity','cwe_identity','attack_mechanism'],true)){return false;}
        if($field==='/about_product'){return $claim==='product_context'&&in_array($contextField,[null,'about','why_it_matters','how_fixes_work'],true);}
        if(str_starts_with($field,'/how_to_check/')){return $claim==='how_to_check'&&in_array($contextField,[null,'check_version','check_exposure','after_patching'],true);}
        foreach(['/headline_hook','/dek','/tldr/','/key_facts/product','/why_it_matters/','/what_happened/','/cover/'] as $prefix){if(str_starts_with($field,$prefix)){return $claim==='product_context'&&in_array($contextField,[null,'about','why_it_matters','how_fixes_work'],true);}}return false;
    }
    public static function roleAllowed(string $role,string $field,string $claim,?string $contextField=null,?string $kind=null): bool {
        if($role==='cyberdat_context'){return !in_array($kind,['version','cve','cwe'],true)&&self::contextAllowed($field,$claim,$contextField);}
        static $policy=null;
        if($policy===null){$root=dirname(__DIR__,2).'/resources/c2/v31/';$manifest=json_decode(file_get_contents($root.'manifest.json'),true,32,JSON_THROW_ON_ERROR);$expected=null;foreach($manifest['files'] as $entry){if($entry['path']==='attribution-roles.json'){$expected=$entry['sha256'];break;}}
            self::need(is_string($expected)&&is_file($root.'attribution-roles.json')&&hash_equals($expected,hash_file('sha256',$root.'attribution-roles.json')),'CAPACITY_UNAVAILABLE');$policy=json_decode(file_get_contents($root.'attribution-roles.json'),true,32,JSON_THROW_ON_ERROR);self::need(($policy['revision']??'')==='c2-attribution-roles/1','CAPACITY_UNAVAILABLE');}
        return in_array($role,$policy['claims'][$claim]??[],true);
    }
    private static function subset(array $a,array $b): bool {return !array_diff($a,$b);}
    private static function any(array $values,callable $predicate): bool {foreach($values as $v){if($predicate($v)){return true;}}return false;}
    private static function unit(array $units,string $id): ?stdClass {foreach($units as $v){if($v->id===$id){return $v;}}return null;}
    private static function mask(string $t,array $numbers): array {
        $chars=CDCA_C2_Unicode::chars($t);$masked=$chars;$seen=[];$covered=[];
        preg_match_all('/\[([1-9][0-9]?)\]/u',$t,$matches,PREG_OFFSET_CAPTURE|PREG_SET_ORDER);
        foreach($matches as $m){$n=(int)$m[1][0];self::need(isset($numbers[$n]),'CITATION_UNKNOWN');$a=mb_strlen(substr($t,0,$m[0][1]));$b=$a+mb_strlen($m[0][0]);self::need(($a===0||$chars[$a-1]!=='[')&&($b===count($chars)||$chars[$b]!==']'),'CITATION_SYNTAX');$seen[]=$n;for($i=$a;$i<$b;++$i){$masked[$i]=' ';$covered[$i]=true;}}
        foreach($chars as $i=>$c){self::need(!in_array($c,['[',']'],true)||isset($covered[$i]),'CITATION_SYNTAX');}return [implode('',$masked),$seen,$covered];
    }
    public static function validate(stdClass $doc,stdClass $snap,CDCA_C2_Facts $facts): void {
        $field='/result/document';$claim=null;$role=null;
        try{self::validateChecked($doc,$snap,$facts,$field,$claim,$role);}
        catch(CDCA_C2_Error $error){if($error->field!==null){throw $error;}throw new CDCA_C2_Error($error->getMessage(),$field,$claim,$role);}
    }
    private static function validateChecked(stdClass $doc,stdClass $snap,CDCA_C2_Facts $facts,?string &$diagnosticField,?string &$diagnosticClaim,?string &$diagnosticRole): void {
        CDCA_C2_Context31::validate($snap);$support=$snap->article_support;$sources=[];foreach($snap->sources as $s){$sources[$s->id]=$s;}$fields=self::leaves($doc);$numbers=[];$used=[];
        foreach($doc->sources as $i=>$s){self::need($s->number===$i+1&&!isset($used[$s->source_id]),'CITATION_NUMBERING');$numbers[$s->number]=$s;$used[$s->source_id]=true;}
        foreach($doc->sources as $s){self::need(isset($sources[$s->source_id])&&self::subset($s->fragment_ids,array_map(static fn($f)=>$f->id,$sources[$s->source_id]->fragments)),'CITATION_UNKNOWN');}
        $masked=[];$coverage=[];$attrs=$doc->attributions;
        foreach($fields as $field=>$t){$diagnosticField=$field;$diagnosticClaim=null;$diagnosticRole=null;self::need(trim($t)!==''&&!str_contains($t,"\r")&&!str_contains($t,"\n")&&!preg_match('~<\s*[A-Za-z!/]|\]\(|javascript:~i',$t),'FIELD_TEXT_INVALID');foreach(CDCA_C2_Unicode::chars($t) as $c){self::need(!in_array(CDCA_C2_Unicode::category($c),['Cf','Cn'],true),'FIELD_TEXT_INVALID');}
            [$masked[$field],$markers,$coverage[$field]]=self::mask($t,$numbers);foreach($markers as $n){self::need(self::any($attrs,static fn($a)=>$a->field===$field&&$a->marker===$n),'CITATION_UNBOUND');}if(str_starts_with($field,'/cover/')){self::need(!$markers,'COVER_CITATION_IN_TEXT');}
            $fold=trim(preg_replace('/[ \t\r\n]+/',' ',CDCA_C2_Unicode::fold(CDCA_C2_Unicode::normalize($t))));foreach(self::BANNED as $bad){self::need(!str_contains($fold,$bad),'STYLE_EMPTY_PHRASE');}self::need(!preg_match('/\bsuppliers?\b/',$fold),'STYLE_SUPPLIER');self::need(!preg_match('/\bimagin(?:e|ed|ing)\b|\billustration\s*:/',$fold),'STYLE_HYPOTHETICAL');
        }
        $diagnosticField='/headline_hook';self::need(!preg_match('/\bvulnerabilit(?:y|ies)\s+(?:in|of|affecting)\b/i',$doc->headline_hook),'STYLE_HEADLINE');$diagnosticField='/dek';$sentences=self::sentences($doc->dek);self::need(count($sentences)>=1&&count($sentences)<=2,'STYLE_DEK');$count=0;foreach($fields as $t){$count+=preg_match_all('/\baccording to\b/i',$t);}self::need($count<=1,'STYLE_REPEATED_ATTRIBUTION');foreach($doc->unknowns as $u){self::need(count(self::sentences($u))===1,'STYLE_UNKNOWN_WORLD_ASSERTION');}
        $diagnosticField='/what_happened/0';$first=CDCA_C2_Unicode::fold(self::sentences($doc->what_happened[0])[0]??'');self::need((bool)preg_match('/exploit(?:ed|ation)|\b(?:can|could|may|allows?|lets?)\b.*\b(?:access|control|take over|expose|bypass|execute|disrupt|steal|alter|leak|compromise|put|give)\b/',$first),'STYLE_NOW');
        self::need(in_array($doc->format,$support->allowed_formats,true),'FORMAT_GATE');self::need(in_array($doc->cover->template_hint,$support->allowed_cover_hints,true),'COVER_HINT_UNSUPPORTED');if($doc->format==='news_explained'){self::need(count($support->paragraph_support)>=2&&(bool)$support->action_support,'FORMAT_GATE');}
        $diagnosticField='/key_facts/cve';self::need($doc->key_facts->cve===$snap->scope->target->cve,'TARGET_MISMATCH');$roles=array_map(static fn($s)=>$s->role,$snap->sources);$diagnosticField='/key_facts/status';$expected=in_array('cisa_kev',$roles,true)?'known_exploited':(array_intersect(['nvd','vendor_advisory','other_official'],$roles)?'reported':'unknown');self::need($doc->key_facts->status===$expected,'KEY_FACT_STATUS_MISMATCH');$diagnosticField='/key_facts/product';[$record]=CDCA_C2_Context31::record($support->context_key);self::need($doc->key_facts->product===$record['display_name'],'KEY_FACT_PRODUCT_MISMATCH');
        $diagnosticField='/key_facts/cwe';$cwes=[];foreach($snap->fact_ledger as $f){if($f->kind==='cwe'&&self::any($f->locations,static fn($l)=>in_array($sources[$l->source_id]->role,['nvd','cisa_kev'],true))){$cwes[]=$f->canonical;}}self::need($doc->key_facts->cwe===$snap->cwes&&$snap->cwes===array_values(array_unique($cwes)),'KEY_FACT_CWE_MISMATCH');
        self::need($doc->format===($snap->admission->decision==='article'?'news_explained':'news_brief')&&$snap->admission->decision!=='editor_review','FORMAT_GATE');
        $cveFacts=[];foreach($snap->fact_ledger as $f){if($f->kind==='cve'){$cveFacts[]=$f->canonical;}}
        foreach($doc->related_cve as $cve){self::need(in_array($cve,$cveFacts,true),'RELATED_CVE_NOT_IN_EVIDENCE');}
        self::need($snap->topic->kind!=='cve'||$doc->related_cve===[$snap->topic->primary_cve],'RELATED_CVE_SCOPE');
        foreach($attrs as $a){$diagnosticField=$a->field;$diagnosticClaim=$a->claim;$diagnosticRole=$sources[$a->source_id]->role??null;self::need(isset($fields[$a->field])||$a->field==='/key_facts/status','ATTRIBUTION_FIELD');self::need(isset($numbers[$a->marker])&&$numbers[$a->marker]->source_id===$a->source_id&&self::subset($a->fragment_ids,$numbers[$a->marker]->fragment_ids),'CITATION_UNKNOWN');$s=$sources[$a->source_id];
            if($s->role==='cyberdat_context'){$cfs=array_map(static fn($f)=>$s->context_provenance->field_map->{$f},$a->fragment_ids);$special=str_starts_with($a->field,'/what_to_do/')&&($fields[$a->field]??'')===self::CLOUD_TEXT&&$support->context_key==='azure-api-management'&&$support->cloud_action_state==='not_stated_in_frozen_vendor_sources'&&$a->claim==='product_context'&&self::subset($cfs,['about','how_fixes_work']);$ok=true;foreach($cfs as $cf){$ok=$ok&&self::contextAllowed($a->field,$a->claim,$cf);}self::need($special||$ok,'CONTEXT_SCOPE_DENIED');}
            else{self::need(self::roleAllowed($s->role,$a->field,$a->claim),'ATTRIBUTION_ROLE');}
            if($a->claim==='source_limit'){self::need(self::any($support->omissions,static fn($u)=>$u->id===$a->support_id&&in_array($a->source_id,$u->sources_reviewed,true)),'SUPPORT_UNKNOWN');}
            if($s->role==='vendor_advisory'){self::need($s->vendor_bulletin->detector->finding_count===0&&!$s->content_truncated,'ATTRIBUTION_ROLE');}
        }
        foreach($fields as $field=>$t){$diagnosticField=$field;$diagnosticClaim=null;$diagnosticRole=null;self::need(self::any($attrs,static fn($a)=>$a->field===$field),'ATTRIBUTION_MISSING');}if($doc->key_facts->status==='known_exploited'){self::need(self::any($attrs,static fn($a)=>$a->field==='/key_facts/status'&&$a->claim==='exploitation'),'ATTRIBUTION_MISSING');}self::need(self::any($attrs,static fn($a)=>$a->field==='/what_happened/0'&&in_array($a->claim,['impact','exploitation'],true)),'STYLE_NOW');
        self::need(count($doc->what_happened)<=count($support->paragraph_support),'FORMAT_GATE');foreach($doc->what_happened as $i=>$t){$u=$support->paragraph_support[$i];self::need(self::any($attrs,static fn($a)=>$a->field==='/what_happened/'.$i&&$a->source_id===$u->source_id&&self::subset($a->fragment_ids,$u->fragment_ids)),'ATTRIBUTION_MISSING');}
        foreach($doc->attack_steps??[] as $i=>$step){$u=self::unit($support->attack_step_support,$step->support_id);self::need($u!==null,'SUPPORT_UNKNOWN');foreach(['title','text'] as $k){self::need(self::any($attrs,static fn($a)=>$a->field==='/attack_steps/'.$i.'/'.$k&&$a->source_id===$u->source_id&&$a->claim==='attack_mechanism'&&$a->support_id===$step->support_id&&self::subset($a->fragment_ids,$u->fragment_ids)),'ATTACK_STEP_UNSUPPORTED');}}
        foreach($doc->affected_table??[] as $i=>$row){$diagnosticField='/affected_table/'.$i;$diagnosticClaim='affected_versions';$diagnosticRole=null;$u=self::unit($support->affected_rows,$row->support_id);self::need($u!==null,'SUPPORT_UNKNOWN');foreach(['component','vulnerable','fixed'] as $k){self::need($row->{$k}===$u->{$k},'AFFECTED_ROW_NOT_LITERAL');}$diagnosticRole=$sources[$u->source_id]->role;self::need($sources[$u->source_id]->role==='vendor_advisory','ATTRIBUTION_ROLE');foreach(['component','vulnerable','fixed'] as $k){self::need(self::any($attrs,static fn($a)=>$a->field==='/affected_table/'.$i.'/'.$k&&$a->source_id===$u->source_id&&in_array($a->claim,['affected_versions','fix'],true)&&$a->support_id===$row->support_id),'ATTRIBUTION_MISSING');}}
        $fixed=[];foreach($support->affected_rows as $row){$fixed[]=$row->fixed;}$fixed=array_values(array_unique($fixed));self::need($doc->key_facts->fixed_in===($fixed?:null),'FIX_SUMMARY_NOT_LITERAL');
        foreach($doc->how_to_check as $i=>$c){$u=self::unit($support->how_to_check_support,$c->support_id);self::need($u!==null,'SUPPORT_UNKNOWN');self::need(self::any($attrs,static fn($a)=>$a->field==='/how_to_check/'.$i.'/text'&&$a->claim==='how_to_check'&&$a->support_id===$c->support_id&&$a->source_id===$u->source_id&&self::subset($a->fragment_ids,$u->fragment_ids)),'ATTRIBUTION_MISSING');}
        $cloud=$support->context_key==='azure-api-management';foreach($doc->what_to_do as $i=>$a){if($a->kind==='cloud_action_unknown'){self::need($cloud&&$support->cloud_action_state==='not_stated_in_frozen_vendor_sources'&&$a->text===self::CLOUD_TEXT,'CLOUD_ACTION_UNSUPPORTED');}else{self::need(!$cloud||$support->cloud_action_state==='stated','CLOUD_ACTION_UNSUPPORTED');$u=self::unit($support->action_support,$a->support_id);self::need($u!==null,'SUPPORT_UNKNOWN');self::need(self::any($attrs,static fn($x)=>$x->field==='/what_to_do/'.$i.'/text'&&in_array($x->claim,['fix','workaround'],true)&&$x->support_id===$a->support_id&&$x->source_id===$u->source_id&&self::subset($x->fragment_ids,$u->fragment_ids)),'ATTRIBUTION_MISSING');}}
        if($cloud&&$support->cloud_action_state==='not_stated_in_frozen_vendor_sources'){self::need(count($doc->what_to_do)===1&&$doc->what_to_do[0]->kind==='cloud_action_unknown','CLOUD_ACTION_UNSUPPORTED');}
        $ledger=[];foreach($snap->fact_ledger as $f){$ledger[$f->id]=$f;}
        foreach($fields as $field=>$t){$diagnosticField=$field;$diagnosticClaim=null;$diagnosticRole=null;$spans=$facts->scan($masked[$field],$snap->fact_ledger);$bindings=array_values(array_filter($doc->fact_bindings,static fn($b)=>$b->field===$field));$used=[];
            foreach($spans as [$start,$end,$kind,$ids]){$found=[];foreach($bindings as $i=>$b){if($b->start===$start&&$b->end===$end&&in_array($b->fact_id,$ids,true)){$found[]=$i;}}self::need(count($found)===1,'UNBOUND_FACT');$used[]=$found[0];}self::need(count($used)===count($bindings)&&count(array_unique($used))===count($bindings),'UNBOUND_FACT');
            foreach($bindings as $b){for($i=$b->start;$i<$b->end;++$i){self::need(!isset($coverage[$field][$i]),'BINDING_ON_CITATION');}$f=$ledger[$b->fact_id]??null;$loc=$f->locations[$b->location_index]??null;self::need($loc!==null,'INPUT_CHANGED');$s=$sources[$loc->source_id];$parts=explode('/',$loc->pointer);$fragment=$s->fragments[(int)($parts[4]??-1)]??null;self::need($fragment!==null,'INPUT_CHANGED');self::need(self::any($attrs,static fn($a)=>$a->field===$field&&$a->source_id===$s->id&&in_array($fragment->id,$a->fragment_ids,true)),'UNBOUND_FACT');$literal=mb_substr(CDCA_C2_Snapshot::pointer($snap,$loc->pointer),$loc->start,$loc->end-$loc->start);self::need(CDCA_C2_Facts::canonical($f->kind,$literal)===$f->canonical,'INPUT_CHANGED');
                if($s->role==='cyberdat_context'){self::need(!in_array($f->kind,['version','cve','cwe'],true),'CONTEXT_SCOPE_DENIED');$special=str_starts_with($field,'/what_to_do/')&&$t===self::CLOUD_TEXT&&$f->kind==='name'&&$f->canonical===CDCA_C2_Facts::canonical('name','Microsoft')&&$cloud&&$support->cloud_action_state==='not_stated_in_frozen_vendor_sources';$cf=$s->context_provenance->field_map->{$fragment->id};self::need($special||self::any($attrs,static fn($a)=>$a->field===$field&&self::contextAllowed($field,$a->claim,$cf)),'CONTEXT_SCOPE_DENIED');}
            }
        }
        foreach($doc->fact_bindings as $b){self::need(isset($fields[$b->field]),'UNBOUND_FACT');}
    }
}
