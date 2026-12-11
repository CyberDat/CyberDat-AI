<?php
/** Exact public KEV records pinned from worker12633ca; no live feed requests. */
function c2KevFixture(string $name,string $cve,int $researchId,string $vendorUrl): array {
 $path=__DIR__.'/../fixtures/content-c2-bulletins/cisa-kev-targets.json';$data=json_decode(file_get_contents($path),true,32,JSON_THROW_ON_ERROR);$entries=$data['entries'];
 if(count($entries)!==3||count(array_unique(array_column($entries,'cveID')))!==3||count(array_unique(array_column($entries,'dateAdded')))!==3||count(array_unique(array_column($entries,'shortDescription')))!==3){throw new RuntimeException('KEV_FIXTURE_NOT_TARGET_SPECIFIC');}
 $row=$entries[$name]??null;if(!$row||$row['cveID']!==$cve){throw new RuntimeException('KEV_FIXTURE_TARGET_MISMATCH');}
 $source=['id'=>'S1','research_item_id'=>$researchId,'source_id'=>$row['cveID'],'source'=>'kev','title'=>$row['vulnerabilityName'],'url'=>'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='.$row['cveID'],'publisher'=>'CISA KEV','published'=>$row['dateAdded'].'T00:00:00Z','source_updated'=>null,'content_hash'=>CDCA_C2_JSON::hash(CDCA_C2_JSON::object($row)),'cves'=>[$row['cveID']],'active'=>true,'kev_confirmed'=>true,'content'=>['level'=>'summary','content_truncated'=>false],'references'=>[$vendorUrl],'notes_links'=>[],'summary'=>$row['shortDescription'],'cisa_original'=>$row];
 $parts=[['vulnerabilityName',$row['vulnerabilityName'],'official_excerpt'],['shortDescription',$row['shortDescription'],'official_excerpt'],['dateAdded#template=cisa-kev-catalog-added/1','Added to the Known Exploited Vulnerabilities catalog on '.$row['dateAdded'].'.','official_excerpt']];$fragments=[];
 foreach($parts as [$field,$text,$kind]){$fragments[]=['source_id'=>'S1','text'=>$text,'evidence_type'=>$kind,'locator'=>'research.payload.cisa_original.'.$field,'verification_status'=>'source_reported'];}
 $fragments[]=['source_id'=>'S1','text'=>json_encode(['cves'=>[$row['cveID']]]),'evidence_type'=>'cve_metadata','locator'=>'research.payload.cve_ids/assessment','verification_status'=>'source_reported'];return ['source'=>$source,'fragments'=>$fragments];
}
