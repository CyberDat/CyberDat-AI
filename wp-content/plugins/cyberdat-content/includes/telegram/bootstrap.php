<?php
/** Approval of an article in the owner's Telegram (owner 31.12). Idle until its tables are installed and `telegram on` was given. */
defined('ABSPATH') || exit;
foreach(['text','store','message','picture','desk','api','cli'] as $module){require_once __DIR__.'/'.$module.'.php';}
