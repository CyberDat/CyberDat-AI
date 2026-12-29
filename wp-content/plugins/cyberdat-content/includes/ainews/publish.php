<?php
/** An approved article becomes a story of AI News at /news/ai/<name>/. Called only from inside CDCA_Publications::publish(). */
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Writes the draft of the story, or refreshes it; it goes public later, by the one call of the publication. */
function cdca_ai_story(int $post,int $job,int $owner,array $doc,array $snapshot): int {
 cdca_need(function_exists('cdan_save_document')&&post_type_exists('ai_news'),'publication_ai_news_missing');$fields=CDCA_AI_Document::post($doc,$snapshot);cdca_need(!cdan_problems($fields,$doc['headline'],$doc['dek']),'publication_ai_news_incomplete');
 $data=['post_type'=>'ai_news','post_status'=>'draft','post_author'=>$owner,'post_title'=>$doc['headline'],'post_excerpt'=>$doc['dek'],'post_name'=>sanitize_title($doc['headline']),'comment_status'=>'closed','ping_status'=>'closed','meta_input'=>['_cdca_c2_publication'=>(string)$job,'_cdca_c2_document_schema'=>$doc['schema']]];if($post){$data['ID']=$post;}
 $id=wp_insert_post(wp_slash($data),true);cdca_need(!is_wp_error($id)&&$id>0,'publication_post_write');cdan_save_document($id,$fields);
 $term=get_term_by('slug',$doc['topic'],'ai_topic');if($term){cdca_need(!is_wp_error(wp_set_object_terms($id,[(int)$term->term_id],'ai_topic')),'publication_post_write');}
 cdca_need(cdan_mark_reviewed($id,$owner),'publication_approval_revoked');return $id;
}
