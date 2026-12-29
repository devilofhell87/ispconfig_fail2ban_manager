<?php

//* Adds the section "Fail2ban" to the menu of the monitor module, below "System State (All Servers)", for administrators
if($app->auth->is_admin()) {
	$app->uses('functions,ispconfig_fail2ban_manager_ui');
	$fail2ban_texts = $app->ispconfig_fail2ban_manager_ui->texts();
	$fail2ban_items = array();
	foreach(array('bans', 'whitelist', 'jobs', 'log', 'versions') as $fail2ban_page) {
		$fail2ban_items[] = array('title' => $fail2ban_texts[$fail2ban_page.'_head_txt'],
			'target' => 'content',
			'link' => 'monitor/fail2ban_'.$fail2ban_page.'.php',
			'html_id' => 'fail2ban_'.$fail2ban_page);
	}
	//* below the section with the overview of all servers, at the end if ISPConfig changes its menu
	$fail2ban_position = count($module['nav']);
	foreach(array_values($module['nav']) as $fail2ban_key => $fail2ban_nav) {
		if(in_array('system', array_column($fail2ban_nav['items'], 'html_id'), true)) $fail2ban_position = $fail2ban_key + 1;
	}
	array_splice($module['nav'], $fail2ban_position, 0, array(array('title' => 'Fail2ban', 'open' => 1, 'items' => $fail2ban_items)));
	unset($fail2ban_texts, $fail2ban_items, $fail2ban_page, $fail2ban_position, $fail2ban_key, $fail2ban_nav);
}
