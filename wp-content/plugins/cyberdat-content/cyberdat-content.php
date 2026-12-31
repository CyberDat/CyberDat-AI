<?php
/**
 * Plugin Name: CyberDat Content Queue
 * Description: Staging preparation, private pull worker and explicitly marked mock drafts. Owner-approved publication slots; private generation worker.
 * Version: 0.9.0
 * Requires PHP: 8.2
 */
defined('ABSPATH') || exit;
define('CDCA_DIR',__DIR__);
function cdca_stage(){return function_exists('cdra_staging')&&cdra_staging();}
foreach(['contracts','evidence','research','store','source-change','enrichment-client','enrichment-store','api','owner-edit','admin','preview','cli'] as $module){require_once __DIR__.'/includes/'.$module.'.php';}
require_once __DIR__.'/includes/c2/bootstrap.php';
require_once __DIR__.'/includes/publication.php';
register_activation_hook(__FILE__,static function(){if(!cdca_stage()){wp_die('Staging Research Agent required.');}CDCA_Store::install();});
add_action('plugins_loaded',static function(){if(cdca_stage()){cdca_admin_hooks();cdca_owner_edit_hooks();cdca_preview_hooks();cdca_publication_hooks();cdca_publication_admin_hooks();add_action('rest_api_init','cdca_routes');}});
