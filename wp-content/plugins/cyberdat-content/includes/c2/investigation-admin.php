<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** The owner's page of the second stream: switch, daily limit, list of publishers, last decisions. */
function cdca_investigation_runtime(): CDCA_C2_Investigation_Import {
 CDCA_C2_Auto_Error::need(cdca_stage()&&current_user_can('manage_options'),'EDITOR_FORBIDDEN');return new CDCA_C2_Investigation_Import(new CDCA_Store());
}
/** One row of the form; an empty name leaves the row out. */
function cdca_investigation_row(array $v): ?array {
 $text=static fn($x)=>is_string($x)?trim(preg_replace('/\s+/u',' ',$x)):'';$list=static fn($x)=>array_values(array_unique(array_filter(array_map('trim',explode(',',$text($x))),static fn($y)=>$y!=='')));$name=$text($v['name']??'');if($name===''){return null;}
 $voices=$list($v['voices']??'');if(!in_array($name,$voices,true)){array_unshift($voices,$name);}$id=$text($v['id']??'');if($id===''){$id=trim(preg_replace('/[^a-z0-9]+/','-',strtolower($name)),'-');}$prefix=$text($v['article_prefix']??'');if($prefix!==''&&!str_ends_with($prefix,'/')){$prefix.='/';}
 return ['id'=>$id,'name'=>$name,'feed'=>$text($v['feed']??''),'article_prefix'=>$prefix,'voices'=>$voices,'products'=>$list($v['products']??'')];
}
function cdca_investigation_page(): void {
 $import=cdca_investigation_runtime();$c=$import->control();$set=CDCA_C2_Investigation_Publishers::setting();$url=esc_url(admin_url('admin-post.php'));
 echo '<div class="wrap"><h1>C2 investigations</h1><p>Articles about investigations that a publisher of this list published itself. One source is enough for them; every other topic keeps two independent organisations. A draft always waits for a person: nothing is published automatically.</p>';
 echo '<form method="post" action="'.$url.'"><input type="hidden" name="action" value="cdca_investigation_settings"><input type="hidden" name="revision" value="'.esc_attr((string)$c['revision']).'">';wp_nonce_field('cdca_investigation_settings');
 echo '<p><label><input type="checkbox" name="enabled" value="1"'.($c['enabled']===1?' checked':'').'> Import investigations automatically (now '.($c['enabled']===1?'ON':'OFF').')</label></p><p><label>At most <input type="number" name="daily_limit" min="1" max="6" value="'.esc_attr((string)$c['daily_limit']).'"> a day</label></p>';submit_button('Save switch');echo '</form>';
 echo '<h2>Publishers</h2><p>Only posts below the article address are read, and only the publisher’s own investigations. A publisher without the tick stays in the list and is not read. Clear the name to remove a row; the last row adds one. A new address also has to be opened in the network gate of the server.</p><form method="post" action="'.$url.'"><input type="hidden" name="action" value="cdca_investigation_publishers"><input type="hidden" name="revision" value="'.esc_attr((string)$set['revision']).'">';wp_nonce_field('cdca_investigation_publishers');
 echo '<table class="widefat striped"><thead><tr><th>Read</th><th>Name</th><th>Feed address</th><th>Articles begin with</th><th>Also called (comma)</th><th>Its products (comma)</th></tr></thead><tbody>';
 foreach([...$set['publishers'],['id'=>'','name'=>'','feed'=>'','article_prefix'=>'','voices'=>[],'products'=>[]]] as $i=>$p){$f=static fn(string $k,string $v,int $size)=>'<input type="text" name="publishers['.$i.']['.$k.']" value="'.esc_attr($v).'" size="'.$size.'">';
  echo '<tr><td><input type="checkbox" name="publishers['.$i.'][on]" value="1"'.(in_array($p['id'],$set['off'],true)?'':' checked').'></td><td><input type="hidden" name="publishers['.$i.'][id]" value="'.esc_attr($p['id']).'">'.$f('name',$p['name'],22).'</td><td>'.$f('feed',$p['feed'],38).'</td><td>'.$f('article_prefix',$p['article_prefix'],38).'</td><td>'.$f('voices',implode(', ',$p['voices']),34).'</td><td>'.$f('products',implode(', ',$p['products']),34).'</td></tr>';}
 echo '</tbody></table>';submit_button('Save publishers');echo '</form><h2>Last decisions</h2>';
 $rows=$import->s->db->get_results("SELECT decision,code,detail,actor,created FROM {$import->s->p}c2_import_audit WHERE research_item=0 AND detail LIKE '%\"stream\":\"investigations\"%' ORDER BY id DESC LIMIT 50",ARRAY_A);
 foreach($rows as $row){$d=json_decode($row['detail'],true)?:[];echo '<details><summary>'.esc_html(gmdate('Y-m-d H:i:s\Z',(int)$row['created']).' · '.($d['publisher']??$d['assessment']['publisher']??'').' · '.$row['decision'].' · '.$row['code'].' · '.($d['title']??$d['assessment']['title']??'')).'</summary><pre style="white-space:pre-wrap">'.esc_html($row['detail']).'</pre></details>';}
 echo '</div>';
}
function cdca_investigation_submit(string $what,array $v): void {
 $import=cdca_investigation_runtime();cdca_need(wp_verify_nonce($v['_wpnonce']??'','cdca_investigation_'.$what)!==false,'content_forbidden');$actor='user:'.get_current_user_id();$revision=(int)($v['revision']??-1);
 if($what==='settings'){$import->configure(($v['enabled']??'')==='1',(int)($v['daily_limit']??0),$revision,$actor);return;}
 $rows=is_array($v['publishers']??null)?$v['publishers']:[];$list=[];$off=[];foreach($rows as $r){$p=is_array($r)?cdca_investigation_row($r):null;if($p!==null){$list[]=$p;if(($r['on']??'')!=='1'){$off[]=$p['id'];}}}$import->savePublishers($list,$revision,$actor,$off);
}
function cdca_investigation_hooks(): void {
 add_action('admin_menu',static function(){if(cdca_stage()){add_submenu_page('cyberdat-research','C2 investigations','C2 investigations','manage_options','cyberdat-c2-investigations','cdca_investigation_page');}},22);
 foreach(['settings','publishers'] as $what){add_action('admin_post_cdca_investigation_'.$what,static function()use($what){try{cdca_investigation_submit($what,wp_unslash($_POST));wp_safe_redirect(admin_url('admin.php?page=cyberdat-c2-investigations'));exit;}catch(Throwable $e){wp_die('INVESTIGATION_PUBLISHER_INVALID'===$e->getMessage()?'A publisher needs a name, two public https addresses without a question mark, and names without special characters.':'Settings refused: open the page again and repeat the change.','C2 investigations',['response'=>409]);}});}
}
