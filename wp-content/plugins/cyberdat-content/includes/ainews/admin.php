<?php
/** What the owner sees of the collector: the source of a card, and one page with the sources and the journal of the choice. */
declare(strict_types=1);
defined('ABSPATH') || exit;
function cdca_ai_words(string $code): string {
 return ['ADVERTISEMENT'=>'реклама','CUSTOMER_STORY'=>'история клиента','TUTORIAL'=>'урок или инструкция','MINOR_RELEASE'=>'мелкая версия','VULNERABILITY'=>'уязвимость, это раздел Cybersecurity','NOT_NEWS'=>'не новость','NOT_ABOUT_AI'=>'не об ИИ','ALREADY_TOLD'=>'об этом уже была статья','TOO_FEW_FACTS'=>'мало фактов','TOO_OLD'=>'старше 7 дней','NO_DATE'=>'нет даты','TOO_SHORT'=>'слишком короткий текст','PROMPT_INJECTION'=>'в тексте есть приказы для ИИ','PAGE_UNREADABLE'=>'страница не прочитана',
  'TAKEN'=>'взято в отбор','ARTICLE'=>'пошло в статью','CHOICE'=>'отбор закончен','SOURCE_FAILED'=>'источник не ответил','CHECK_UNAVAILABLE'=>'проверка текста недоступна, повторим','TASK_FAILED'=>'ПК не справился с заданием','TASK_RETURNED'=>'задание вернулось в очередь'][$code]??$code;
}
function cdca_ai_time(int $at): string {return $at?(new DateTimeImmutable('@'.$at))->setTimezone(new DateTimeZone('Europe/Berlin'))->format('d.m.Y H:i'):'ещё не было';}
function cdca_ai_evidence(CDCA_Store $s,array $job): void {
 $a=new CDCA_AI_Store($s);$row=$a->row("SELECT input_json FROM {$s->p}c2_snapshots WHERE job_id=%d ORDER BY revision DESC LIMIT 1",(int)$job['id']);$in=$row?json_decode($row['input_json'],true):null;if(!$in){echo '<p>Источник этого задания недоступен.</p>';return;}
 echo '<div class="cdca-evidence"><h3>Источники</h3><ul>';foreach($in['evidence_snapshot']['sources'] as $x){echo '<li><a href="'.esc_url($x['url'],['https']).'" rel="noopener noreferrer" target="_blank">'.esc_html($x['title']).'</a> · '.esc_html($x['publisher'].' · '.$x['published_at'].' · '.mb_strlen($x['text']).' знаков'.($x['supplementary']?' · только дополнение':'')).'</li>';}echo '</ul>';
 foreach($in['evidence_snapshot']['sources'] as $x){echo '<details><summary>'.esc_html('Текст источника: '.$x['publisher']).'</summary><pre style="white-space:pre-wrap;max-height:400px;overflow:auto">'.esc_html($x['text']).'</pre></details>';}
 $t=$a->row("SELECT state,error,tries,updated FROM {$a->t('tasks')} WHERE job_id=%d ORDER BY id DESC LIMIT 1",(int)$job['id']);if($t){echo '<p>'.esc_html('Задание для ПК: '.(['open'=>'ждёт','leased'=>'пишется сейчас','done'=>'выполнено','failed'=>'не получилось','cancelled'=>'отменено'][$t['state']]??$t['state']).($t['error']!==''?' · '.$t['error']:'').' · '.cdca_ai_time((int)$t['updated'])).'</p>';}echo '</div>';
}
function cdca_ai_page(): void {
 cdca_need(cdca_stage()&&cdca_admin_can_view(),'content_forbidden');$a=new CDCA_AI_Store(new CDCA_Store());echo '<div class="wrap"><h1>AI News: сбор и отбор</h1>';if(!CDCA_AI_Store::installed()){echo '<p>Сбор ещё не установлен.</p></div>';return;}
 echo '<p>'.esc_html((CDCA_AI_Store::enabled()?'Сбор и отбор включены.':'Отбор выключен.').' Статей сегодня ещё можно начать: '.$a->places().' из '.CDCA_AI_Sources::policy('per_day').'. Ждут отбора: '.(int)$a->row("SELECT COUNT(*) n FROM {$a->t('items')} WHERE state='ready'")['n'].'.').'</p>';
 $taken=$a->rows("SELECT event_title,MAX(weight) weight,COUNT(*) n FROM {$a->t('items')} WHERE state='taken' GROUP BY event,event_title ORDER BY weight DESC LIMIT 20");if($taken){echo '<h2>Отобрано, ждёт места</h2><ul>';foreach($taken as $t){echo '<li>'.esc_html($t['event_title'].' · важность '.$t['weight'].' · источников '.$t['n']).'</li>';}echo '</ul>';}
 echo '<h2>Журнал</h2><table class="widefat striped"><thead><tr><th>Когда</th><th>Источник</th><th>Что</th><th>Подробности</th></tr></thead><tbody>';
 foreach($a->rows("SELECT * FROM {$a->t('log')} ORDER BY id DESC LIMIT 300") as $r){$s=CDCA_AI_Sources::all()[$r['source']]??null;$note=$r['code']==='SOURCE_FAILED'?$r['note'].' (технический код)':$r['note'];echo '<tr><td>'.esc_html(cdca_ai_time((int)$r['created'])).'</td><td>'.esc_html($s['name']??'').'</td><td>'.esc_html(cdca_ai_words($r['code'])).'</td><td>'.esc_html($note).((int)$r['job_id']?' · <a href="'.esc_url(cdca_admin_job_url((int)$r['job_id'])).'">#'.(int)$r['job_id'].'</a>':'').'</td></tr>';}
 echo '</tbody></table><h2>Источники</h2><table class="widefat striped"><thead><tr><th>Источник</th><th>Последний удачный сбор</th><th>Следующий</th><th>Ошибка</th></tr></thead><tbody>';$state=array_column($a->rows("SELECT * FROM {$a->t('sources')}"),null,'source');
 foreach(CDCA_AI_Sources::all() as $id=>$s){$r=$state[$id]??['last_ok'=>0,'next_at'=>0,'error'=>''];echo '<tr><td>'.esc_html($s['name']).'</td><td>'.esc_html(cdca_ai_time((int)$r['last_ok'])).'</td><td>'.esc_html((int)$r['next_at']?cdca_ai_time((int)$r['next_at']):'при первом сборе').'</td><td>'.esc_html($r['error']).'</td></tr>';}echo '</tbody></table></div>';
}
function cdca_ai_hooks(): void {
 add_action('admin_menu',static function(){if(current_user_can('manage_options')){add_submenu_page('cyberdat-research','AI News: сбор и отбор','AI News: отбор','manage_options','cyberdat-ai-journal','cdca_ai_page');}},21);
}
