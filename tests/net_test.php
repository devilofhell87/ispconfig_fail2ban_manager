<?php

//* php tests/net_test.php
require __DIR__.'/../ispconfig_fail2ban_manager/lib/fail2ban_net.inc.php';
$net = new fail2ban_net();
$failed = 0;
function check($got, $expected, $what) {
	global $failed;
	if($got === $expected) return;
	$failed++;
	echo 'FAILED '.$what.': got '.var_export($got, true).', expected '.var_export($expected, true)."\n";
}

foreach(array(
	'192.0.2.1' => '192.0.2.1', ' 192.0.2.1 ' => '192.0.2.1', '192.0.2.1/32' => '192.0.2.1',
	'192.0.2.77/24' => '192.0.2.0/24', '192.0.2.77/29' => '192.0.2.72/29', '10.1.2.3/8' => '10.0.0.0/8',
	'2001:DB8:0::5' => '2001:db8::5', '2001:db8::5/32' => '2001:db8::/32', '2001:db8::5/128' => '2001:db8::5',
	'2001:db8:ffff::/33' => '2001:db8:8000::/33', '::ffff:192.0.2.1' => '192.0.2.1',
	'0.0.0.0/0' => false, '10.0.0.0/7' => false, '::/0' => false, '192.0.2.1/33' => false, '192.0.2.1/' => false,
	'192.0.2.1/24/24' => false, '192.0.2' => false, '--all' => false, '1.2.3.4;id' => false, '' => false, "192.0.2.1/24\n1" => false
) as $input => $expected) check($net->normalize($input), $expected, 'normalize '.$input);
check($net->normalize(array('1')), false, 'normalize array');
check($net->normalize('10.0.0.0/15', 16, 32), false, 'ban limit');

foreach(array(
	array('192.0.2.1', '192.0.2.0/24', true), array('192.0.2.0/24', '192.0.2.1', true), array('192.0.3.1', '192.0.2.0/24', false),
	array('192.0.2.72/29', '192.0.2.80', false), array('2001:db8::1', '2001:db8::/32', true),
	array('2001:db9::1', '2001:db8::/32', false), array('192.0.2.1', '2001:db8::/32', false), array('user', '192.0.2.1', false)
) as $case) check($net->overlaps($case[0], $case[1]), $case[2], 'overlaps '.$case[0].' '.$case[1]);

foreach(array(
	array('', '1.8.0', 'required'), array('1.7.0', '1.8.0', 'required'), array('1.8.0', '1.8.0', 'current'),
	array('1.8.0', '1.10.0', 'available'), array('1.10.0', '1.9.0', 'newer')
) as $case) check(fail2ban_net::updateState($case[0], $case[1]), $case[2], 'updateState '.$case[0].' '.$case[1]);

$bans = array(array('192.0.2.1', 5), array('192.0.2.0/24', 6), array('198.51.100.7', 7), array('198.51.0.0/16', 8), array('2001:db8::1', 9), array('user', 10));
check($net->covered($bans, array(array('192.0.2.1'), array('198.51.100.0/24'), array('2001:db8::/32'), array('user'))), array($bans[0], $bans[2], $bans[4]), 'covered');
check($net->covered($bans, array()), array(), 'covered by nothing');

echo $failed ? $failed." failed\n" : "ok\n";
exit($failed ? 1 : 0);
