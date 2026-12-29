<?php

/*
 * The releases of this extension on GitHub, used by the panel and by the server part.
 */
class fail2ban_release {

	//* fixed here on purpose: nothing in the panel or the database can change the source of an update
	const URL = 'https://github.com/devilofhell87/ispconfig_fail2ban_manager/releases';

	/** Version of the latest release, false when it can not be determined */
	public function latest() {
		//* GitHub answers with a redirect to .../releases/tag/v<version>
		$curl = $this->request(self::URL.'/latest', 15);
		curl_setopt($curl, CURLOPT_NOBODY, true);
		curl_exec($curl);
		$target = (string)curl_getinfo($curl, CURLINFO_REDIRECT_URL);
		return preg_match('#^'.preg_quote(self::URL, '#').'/tag/v(\d+\.\d+\.\d+)$#D', $target, $match) ? $match[1] : false;
	}

	/** The changelog of a release, false when it can not be read */
	public function changelog($version) {
		if(!preg_match('/^\d+\.\d+\.\d+$/D', $version)) return false;
		$curl = $this->request(dirname(self::URL).'/raw/v'.$version.'/CHANGELOG.md', 15);
		//* the files of the repository are on another host
		curl_setopt($curl, CURLOPT_FOLLOWLOCATION, true);
		curl_setopt($curl, CURLOPT_MAXREDIRS, 3);
		curl_setopt($curl, CURLOPT_RETURNTRANSFER, true);
		curl_setopt($curl, CURLOPT_MAXFILESIZE, 1048576);
		$text = curl_exec($curl);
		return is_string($text) && $text != '' ? $text : false;
	}

	/**
	 * The sections of a changelog as HTML: the versions after $from up to $to, only $to when they are the same.
	 * Everything is escaped, only headings, lists, bold and code are formatted. '' when there is no such section.
	 */
	public function changes($text, $from, $to) {
		$html = '';
		$show = false;
		$list = false;
		$item = '';
		$flush = function() use (&$html, &$item, &$list) {
			if($item === '') return;
			$line = htmlspecialchars($item, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
			$line = preg_replace(array('/\*\*(.+?)\*\*/', '/`([^`]+)`/'), array('<strong>$1</strong>', '<code>$1</code>'), $line);
			$html .= $list ? '<li>'.$line.'</li>' : '<p>'.$line.'</p>';
			$item = '';
		};
		$close = function() use (&$html, &$list, $flush) {
			$flush();
			if($list) $html .= '</ul>';
			$list = false;
		};
		foreach(preg_split('/\r?\n/', $text) as $line) {
			if(preg_match('/^## (\d+\.\d+\.\d+)(.*)$/', $line, $match)) {
				$close();
				$show = $match[1] === $to || (version_compare($match[1], $from, '>') && version_compare($match[1], $to, '<'));
				if($show) $html .= '<h3>'.htmlspecialchars($match[1].$match[2], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</h3>';
			} elseif(!$show) {
				continue;
			} elseif(strpos($line, '### ') === 0) {
				$close();
				$html .= '<h4>'.htmlspecialchars(substr($line, 4), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</h4>';
			} elseif(strpos($line, '- ') === 0) {
				$flush();
				if(!$list) $html .= '<ul>';
				$list = true;
				$item = substr($line, 2);
			} elseif(trim($line) === '') {
				$close();
			} else {
				$item = ltrim($item.' '.trim($line));
			}
		}
		$close();
		return $html;
	}

	/** HTTPS only, curl checks the certificate */
	public function request($url, $timeout) {
		$curl = curl_init($url);
		curl_setopt($curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
		curl_setopt($curl, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
		curl_setopt($curl, CURLOPT_FAILONERROR, true);
		curl_setopt($curl, CURLOPT_CONNECTTIMEOUT, 10);
		curl_setopt($curl, CURLOPT_TIMEOUT, $timeout);
		curl_setopt($curl, CURLOPT_USERAGENT, 'ispconfig_fail2ban_manager');
		return $curl;
	}

}
