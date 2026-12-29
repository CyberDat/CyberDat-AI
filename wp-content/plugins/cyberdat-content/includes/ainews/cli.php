<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Commands of AI News for the operator and for the timer. Loading the plugin runs none of them. */
final class CDCA_AI_CLI {
 private function ready(): CDCA_AI_Store {cdca_need(defined('WP_CLI')&&WP_CLI&&cdca_stage()&&current_user_can('manage_options'),'content_forbidden');return new CDCA_AI_Store(new CDCA_Store());}
 /** Four tables of its own. Nothing is collected and nothing is chosen until ai-switch on. */
 public function install(): void {$this->ready();CDCA_AI_Store::install();WP_CLI::success('AI News tables ready; collecting and choosing are '.(CDCA_AI_Store::enabled()?'on.':'off.'));}
 /** @synopsis <on|off> */
 public function switch($args): void {$this->ready();cdca_need(CDCA_AI_Store::installed()&&in_array($args[0]??'',['on','off'],true),'ai_not_installed');update_option('cdca_ai_enabled',$args[0]==='on'?'1':'0',true);WP_CLI::success('AI News is '.$args[0].'.');}
 /** Reads the list and one article of every source once, under the name of the server. Stores nothing. */
 public function check_sources(): void {
  $this->ready();$bad=0;$rows=CDCA_AI_Collect::check(null,static function(array $r)use(&$bad){$bad+=$r['ok']?0:1;WP_CLI::line(sprintf('%-4s %-20s list=%s entries=%d newest=%s page=%s chars=%d',$r['ok']?'OK':'BAD',$r['source'],$r['list'],$r['entries'],$r['newest']?:'-',$r['page']?:'-',$r['chars']));});
  WP_CLI::line(count($rows)-$bad.' of '.count($rows).' sources answered.');if($bad){WP_CLI::halt(1);}
 }
 /** One round: the sources that are due. For the timer. */
 public function collect(): void {$this->ready();if(!CDCA_AI_Store::enabled()){WP_CLI::line('{"enabled":false}');return;}WP_CLI::line(wp_json_encode(['enabled'=>true,'sources'=>(new CDCA_AI_Collect($this->ready()))->run()]));}
 public function status(): void {
  $a=$this->ready();$out=['installed'=>CDCA_AI_Store::installed(),'enabled'=>CDCA_AI_Store::enabled()];if($out['installed']){$out+=['places_today'=>$a->places(),'items'=>array_column($a->rows("SELECT state,COUNT(*) n FROM {$a->t('items')} GROUP BY state"),'n','state'),'tasks'=>array_column($a->rows("SELECT state,COUNT(*) n FROM {$a->t('tasks')} GROUP BY state"),'n','state'),'failing'=>array_column($a->rows("SELECT source,error FROM {$a->t('sources')} WHERE error<>''"),'error','source')];}WP_CLI::line(wp_json_encode($out));
 }
}
if(defined('WP_CLI')&&WP_CLI&&class_exists('WP_CLI')){$c=new CDCA_AI_CLI();foreach(['install'=>'install','switch'=>'switch','check-sources'=>'check_sources','collect'=>'collect','status'=>'status'] as $name=>$method){WP_CLI::add_command('cyberdat-content ai-'.$name,[$c,$method]);}}
