<?php
/** wp cyberdat-content telegram-install|telegram-switch|telegram-status|telegram-work */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_TG_CLI {
 /** Three tables and the owner whose presses count. Turns nothing on. Run it with --user=<owner>. */
 public static function install(): void {
  $owner=get_current_user_id();cdca_need(current_user_can('manage_options')&&current_user_can('publish_posts'),'telegram_owner');CDCA_TG_Store::install($owner);WP_CLI::success('Telegram tables ready, the owner is user '.$owner.'. Nothing is sent before telegram-switch on.');
 }
 public static function turn(array $args): void {
  cdca_need(cdca_stage()&&current_user_can('manage_options')&&in_array($args[0]??'',['on','off'],true)&&CDCA_TG_Store::installed(),'telegram_switch');$on=$args[0]==='on';
  if($on&&!CDCA_TG_Store::enabled()){update_option(CDCA_TG_Store::SINCE,time(),false);}update_option(CDCA_TG_Store::ENABLED,$on?1:0,false);WP_CLI::success('Telegram approval is '.($on?'on':'off').'.');
 }
 public static function status(): void {
  $s=new CDCA_Store();$there=CDCA_TG_Store::installed(true);$alive=(int)@filemtime(CDCA_TG_Desk::spool().'/alive');
  $n=static fn(string $sql)=>$there?(int)$s->db->get_var($sql):0;WP_CLI::line(cdca_json(['installed'=>$there,'enabled'=>CDCA_TG_Store::enabled(),'owner'=>(int)get_option(CDCA_TG_Store::OWNER,0),'listener_seconds_ago'=>$alive?time()-$alive:null,'translations'=>$n("SELECT COUNT(*) FROM {$s->p}tg_texts WHERE ru<>''"),'articles_in_chat'=>$n("SELECT COUNT(*) FROM {$s->p}tg_messages WHERE body LIKE '%\"sum\"%'"),'waiting_to_be_sent'=>count(glob(CDCA_TG_Desk::spool().'/out/*.json')?:[])]));
 }
 /** Runs for some minutes and ends; systemd starts it again. One at a time. */
 public static function work(array $args,array $options): void {
  cdca_need(cdca_stage()&&PHP_SAPI==='cli','staging_only');$until=time()+max(0,min(3600,(int)($options['seconds']??300)));global $wpdb;$lock='cdca_telegram_'.substr(hash('sha256',(new CDCA_Store())->p),0,32);
  cdca_need((int)$wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s,5)',$lock))===1,'telegram_busy');$next=0;$look=0;$last=null;
  // A stop comes between two presses, never in the middle of one.
  if(function_exists('pcntl_async_signals')){pcntl_async_signals(true);pcntl_signal(SIGTERM,static function()use(&$until): void {$until=0;});}
  do{
   if(!CDCA_TG_Store::installed()){WP_CLI::warning('Telegram tables are not installed.');return;}
   $desk=new CDCA_TG_Desk(new CDCA_Store(),CDCA_TG_Desk::spool());$there=$desk->arrived();
   // A decision on the site shows in the chat within seconds, not at the next half minute.
   if(time()>=$look){$look=time()+4;if(CDCA_TG_Store::enabled()&&($moved=$desk->moved())!==$last){$last=$moved;$next=0;}}
   if($there||time()>=$next){self::fresh();
    if(CDCA_TG_Store::enabled()&&self::owner()){$jobs=$there?$desk->receive():[];foreach($jobs as $job){$desk->tell($job);}if($there){$desk->board();}if(time()>=$next){$desk->round();$next=time()+30;}}
    else{$next=time()+30;}
   }
   if(time()<$until){usleep(400000);}
  }while(time()<$until);
  (new CDCA_TG_Store(new CDCA_Store()))->tidy();$wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)',$lock));
 }
 /** Options, users and posts as they are now, not as they were when this process began. */
 private static function fresh(): void {if(function_exists('wp_cache_supports')&&wp_cache_supports('flush_runtime')){wp_cache_flush_runtime();}elseif(!wp_using_ext_object_cache()){wp_cache_flush();}wp_set_current_user(0);}
 /** The presses are the owner's: with the rights the owner has at this moment. */
 private static function owner(): bool {$id=(int)get_option(CDCA_TG_Store::OWNER,0);if($id<1||!user_can($id,'manage_options')||!user_can($id,'publish_posts')){return false;}wp_set_current_user($id);return true;}
}
if(defined('WP_CLI')&&WP_CLI&&class_exists('WP_CLI')){foreach(['install','switch'=>'turn','status','work'] as $name=>$method){WP_CLI::add_command('cyberdat-content telegram-'.(is_string($name)?$name:$method),[CDCA_TG_CLI::class,$method]);}}
