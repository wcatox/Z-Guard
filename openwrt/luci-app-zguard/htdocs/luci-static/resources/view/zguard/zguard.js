'use strict';
'require fs';
'require rpc';
'require uci';
'require ui';
'require form';
'require view';

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: [ 'name' ],
	expect: { '': {} }
});

var callDeviceStatus = rpc.declare({
	object: 'network.device',
	method: 'status',
	params: [ 'name' ],
	expect: { '': {} }
});

var callInitAction = rpc.declare({
	object: 'luci',
	method: 'setInitAction',
	params: [ 'name', 'action' ],
	expect: { result: false }
});

var ZGUARD_DIR = '/etc/zguard';
var _reloadTimer = null;

function scheduleZguardReload() {
	if (_reloadTimer)
		window.clearTimeout(_reloadTimer);
	_reloadTimer = window.setTimeout(function() {
		_reloadTimer = null;
		L.resolveDefault(callInitAction('zguard', 'reload'), null);
	}, 250);
}

function writeAndReload(path, content) {
	return fs.write(path, (content || '').replace(/\r\n/g, '\n')).then(function(res) {
		scheduleZguardReload();
		return res;
	});
}

var ZG_CSS = [
	'.zg-panel { display: flex; flex-direction: column; margin-bottom: 16px; color: #EFEFF1; font-size: 13px; }',
	'.zg-panel > * { margin-bottom: 12px; }',
	'.zg-panel > *:last-child { margin-bottom: 0; }',
	'.zg-panel *, .zg-panel *::before, .zg-panel *::after { box-sizing: border-box; }',
	'.zg-panel .zg-hero { display: flex; align-items: center; flex-wrap: wrap; padding: 14px 16px; background: #131417; border: 1px solid rgba(255,255,255,0.07); border-radius: 12px; animation: zg-fade-up .22s ease-out both; }',
	'.zg-panel .zg-logo { flex: 0 0 auto; width: 28px; height: 28px; display: inline-flex; align-items: center; justify-content: center; margin-right: 12px; }',
	'.zg-panel .zg-logo svg { display: block; width: 28px; height: 28px; }',
	'.zg-panel .zg-hero-info { flex: 1 1 180px; min-width: 0; }',
	'.zg-panel .zg-brand { font-size: 15px; font-weight: 700; letter-spacing: .05em; line-height: 1.2; color: #EFEFF1; }',
	'.zg-panel .zg-sub { margin-top: 2px; font-size: 12px; line-height: 1.35; color: #9EA3AD; word-break: break-word; }',
	'.zg-panel .zg-status { display: inline-flex; align-items: center; margin-left: auto; padding: 5px 10px; background: #181A1D; border: 1px solid rgba(255,255,255,0.07); border-radius: 7px; font-size: 12px; font-weight: 600; color: #EFEFF1; white-space: nowrap; }',
	'.zg-panel .zg-dot { display: inline-block; width: 8px; height: 8px; margin-right: 7px; border-radius: 50%; background: #6E737D; }',
	'.zg-panel .zg-dot-on { background: #2AD67E; animation: zg-pulse 2.4s ease-in-out infinite; }',
	'.zg-panel .zg-dot-wait { background: #E5A93C; }',
	'.zg-panel .zg-dot-off { background: #E55C58; }',
	'.zg-panel .zg-metrics { display: flex; }',
	'.zg-panel .zg-metric { flex: 1 1 0; padding: 9px 12px; background: #181A1D; border: 1px solid rgba(255,255,255,0.07); border-radius: 10px; }',
	'.zg-panel .zg-metric + .zg-metric { margin-left: 8px; }',
	'.zg-panel .zg-metric-label { font-size: 10px; font-weight: 700; letter-spacing: .05em; color: #6E737D; }',
	'.zg-panel .zg-metric-val { margin-top: 2px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 14px; color: #EFEFF1; font-variant-numeric: tabular-nums; }',
	'.zg-panel .zg-card { padding: 14px 16px; background: #181A1D; border: 1px solid rgba(255,255,255,0.07); border-radius: 12px; animation: zg-fade-up .22s ease-out .04s both; }',
	'.zg-panel .zg-card-title { margin: 0 0 8px; font-size: 12px; font-weight: 700; letter-spacing: .04em; color: #9EA3AD; }',
	'.zg-panel .zg-table { width: 100%; margin: 0; border-collapse: collapse; background: transparent; }',
	'.zg-panel .zg-table tr, .zg-panel .zg-table th, .zg-panel .zg-table td { background: transparent !important; }',
	'.zg-panel .zg-table .table-titles th { padding: 0 0 8px; font-size: 11px; font-weight: 700; letter-spacing: .04em; color: #6E737D; text-align: left; border-bottom: 1px solid rgba(255,255,255,0.07) !important; }',
	'.zg-panel .zg-table .td { padding: 8px 0; font-size: 13px; color: #9EA3AD; border-bottom: 1px solid rgba(255,255,255,0.07) !important; }',
	'.zg-panel .zg-table tr:last-child .td { border-bottom: none !important; }',
	'.zg-panel .zg-table .zg-num { width: 88px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: #EFEFF1; text-align: right; font-variant-numeric: tabular-nums; }',
	'.zg-panel .zg-actions { display: flex; justify-content: flex-end; flex-wrap: wrap; }',
	'.zg-panel .zg-btn { appearance: none; padding: 9px 14px; border-radius: 10px; font-size: 13px; font-weight: 600; cursor: pointer; box-shadow: none !important; text-shadow: none !important; transition: background-color .16s ease, border-color .16s ease, transform .12s ease, opacity .16s ease; }',
	'.zg-panel .zg-btn + .zg-btn { margin-left: 8px; }',
	'.zg-panel .zg-btn:active { transform: scale(.97); }',
	'.zg-panel .zg-btn:disabled { opacity: .55; cursor: default; }',
	'.zg-panel .zg-btn-primary { background: #10E07A !important; color: #09110D !important; border: 1px solid transparent !important; }',
	'.zg-panel .zg-btn-primary:hover { background: #28EB8B !important; }',
	'.zg-panel .zg-btn-primary:active { background: #0BC469 !important; }',
	'.zg-panel .zg-btn-neutral { background: #212428 !important; color: #EFEFF1 !important; border: 1px solid rgba(255,255,255,0.14) !important; }',
	'.zg-panel .zg-btn-neutral:hover { background: #2A2E33 !important; }',
	'.zg-panel .zg-log { margin: 0; max-height: 180px; overflow: auto; padding: 10px 12px; background: #101214; border: 1px solid rgba(255,255,255,0.07); border-radius: 10px; color: #9EA3AD; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }',
	'@keyframes zg-fade-up { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }',
	'@keyframes zg-pulse { 0%, 100% { opacity: 1; } 50% { opacity: .45; } }',
	'@media (prefers-reduced-motion: reduce) { .zg-panel .zg-hero, .zg-panel .zg-card { animation: none; } .zg-panel .zg-dot-on { animation: none; } }'
].join('\n');

function ensureStyle() {
	if (typeof document === 'undefined' || document.getElementById('zg-panel-style'))
		return;
	var style = document.createElement('style');
	style.id = 'zg-panel-style';
	style.type = 'text/css';
	style.appendChild(document.createTextNode(ZG_CSS));
	(document.head || document.getElementsByTagName('head')[0]).appendChild(style);
}

function buildLogo() {
	var wrap = E('span', { class: 'zg-logo' });
	wrap.innerHTML =
		'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="28" height="28" fill="none" aria-hidden="true" focusable="false">' +
		'<defs>' +
		'<clipPath id="zg-clip"><path d="M 420,109 C 625,109 815,146 892,210 C 934,245 944,282 944,322 C 944,412 882,484 768,532 C 655,580 480,620 348,668 C 438,698 545,710 645,706 C 718,703 754,688 770,664 C 788,636 814,624 844,624 C 898,624 928,672 928,735 C 928,832 862,884 745,900 C 652,912 558,914 465,914 C 265,914 138,886 98,818 C 82,791 79,758 79,722 C 79,618 148,540 278,488 C 418,432 630,398 750,336 C 648,314 532,308 438,318 C 342,328 295,352 280,382 C 265,412 240,439 214,439 C 150,439 102,346 102,252 C 102,158 178,109 420,109 Z"/></clipPath>' +
		'<linearGradient id="zg-g-top" x1="200" y1="160" x2="660" y2="350" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#14171B"/><stop offset="65%" stop-color="#0C0E11"/><stop offset="100%" stop-color="#0B0D10"/></linearGradient>' +
		'<linearGradient id="zg-g-right" x1="875" y1="170" x2="860" y2="520" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#262B32"/><stop offset="45%" stop-color="#14181C"/><stop offset="100%" stop-color="#040507"/></linearGradient>' +
		'<linearGradient id="zg-g-bend" x1="520" y1="400" x2="180" y2="870" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#0B0D10"/><stop offset="28%" stop-color="#1B1F25"/><stop offset="52%" stop-color="#272C33"/><stop offset="76%" stop-color="#0D1013"/><stop offset="94%" stop-color="#020304"/></linearGradient>' +
		'<linearGradient id="zg-g-bottom" x1="330" y1="740" x2="870" y2="760" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#040506"/><stop offset="40%" stop-color="#090B0E"/><stop offset="100%" stop-color="#121519"/></linearGradient>' +
		'</defs>' +
		'<g clip-path="url(#zg-clip)">' +
		'<rect x="0" y="0" width="1024" height="1024" fill="url(#zg-g-top)"/>' +
		'<path d="M 620,90 L 960,90 L 960,570 L 660,570 C 770,480 822,420 822,342 C 822,225 745,145 620,90 Z" fill="url(#zg-g-right)"/>' +
		'<path d="M 750,336 L 822,342 C 822,420 770,478 672,518 C 555,565 415,604 332,650 C 290,676 280,714 282,756 C 288,834 365,882 510,890 L 620,895 L 620,940 L 50,940 L 50,336 Z" fill="url(#zg-g-bend)"/>' +
		'<path d="M 332,650 C 290,676 280,714 282,756 C 288,834 365,882 510,890 C 665,898 815,885 880,835 C 910,810 912,774 910,735 C 908,680 882,636 844,636 L 765,664 L 700,640 L 332,640 Z" fill="url(#zg-g-bottom)"/>' +
		'<path d="M 282,378 C 268,416 242,443 214,443 C 146,443 98,348 98,252 C 98,154 176,105 420,105 C 590,105 718,136 785,198 C 830,240 848,286 848,342 C 848,432 790,498 690,545 C 595,592 455,630 348,668 C 322,682 305,712 307,752 C 312,818 380,858 510,865 C 655,873 792,860 852,816 C 884,792 890,762 888,728 C 885,682 864,650 832,650 C 806,650 784,660 770,676 L 766,664 C 786,634 812,620 844,620 C 902,620 932,670 932,735 C 932,836 864,888 745,904 C 665,915 585,918 505,914 C 365,906 270,862 258,765 C 252,714 268,666 318,630 C 392,576 535,535 655,488 C 752,450 798,402 798,342 C 798,292 782,250 742,216 C 680,164 565,155 420,155 C 215,155 142,188 142,255 C 142,332 180,410 218,412 C 242,413 262,398 274,378 Z" fill="#10DC42"/>' +
		'</g></svg>';
	return wrap;
}

function getServiceStatus() {
	return L.resolveDefault(callServiceList('zguard'), {}).then(function(res) {
		try {
			return res['zguard']['instances']['zguard'];
		} catch (e) {
			return null;
		}
	});
}

function formatBytes(bytes) {
	if (!bytes || bytes <= 0) return '0 B';
	var units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	var i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
	return (bytes / Math.pow(1024, i)).toFixed(i > 0 ? 1 : 0) + ' ' + units[i];
}

function countEntries(text) {
	if (!text) return 0;
	var n = 0;
	text.split(/\r?\n/).forEach(function(line) {
		line = line.replace(/^\s+|\s+$/g, '');
		if (line !== '' && line.charAt(0) !== '#')
			n++;
	});
	return n;
}

function renderStatus(status, dev, counts, lastLog) {
	var running = (status != null && status.running === true),
	    enabled = (uci.get('zguard', 'main', 'enabled') === '1');

	ensureStyle();

	var wrapper = E('div', { class: 'iface-wrapper zg-panel' });

	var statusState, statusText, statusMessage;
	if (running) {
		statusState = 'on';
		statusText = _('Running');
		statusMessage = _('Z-Guard is running.');
	} else if (enabled) {
		statusState = 'wait';
		statusText = _('Enabled, not running');
		statusMessage = _('Z-Guard is enabled but not running. Check the profile at /etc/zguard/profile.json and logread -e zguard.');
	} else {
		statusState = 'off';
		statusText = _('Disabled');
		statusMessage = _('Z-Guard is disabled.');
	}

	wrapper.appendChild(E('div', { class: 'zg-hero' }, [
		buildLogo(),
		E('div', { class: 'zg-hero-info' }, [
			E('div', { class: 'zg-brand' }, 'Z-GUARD'),
			E('div', { class: 'zg-sub' }, statusMessage)
		]),
		E('div', { class: 'zg-status' }, [
			E('span', { class: 'zg-dot zg-dot-' + statusState }),
			E('span', {}, statusText)
		])
	]));

	if (running && dev && dev.statistics) {
		wrapper.appendChild(E('div', { class: 'zg-metrics' }, [
			E('div', { class: 'zg-metric' }, [
				E('div', { class: 'zg-metric-label' }, 'RX'),
				E('div', { class: 'zg-metric-val' }, formatBytes(dev.statistics.rx_bytes))
			]),
			E('div', { class: 'zg-metric' }, [
				E('div', { class: 'zg-metric-label' }, 'TX'),
				E('div', { class: 'zg-metric-val' }, formatBytes(dev.statistics.tx_bytes))
			])
		]));
	}

	wrapper.appendChild(E('div', { class: 'zg-card' }, [
		E('table', { class: 'table cbi-section-table zg-table' }, [
			E('tr', { class: 'tr table-titles' }, [
				E('th', { class: 'th left', colspan: '2' }, _('Domain counts (/etc/zguard)')),
			]),
			E('tr', { class: 'tr' }, [
				E('td', { class: 'td left' }, _('VPN (vpn-domains.txt)')),
				E('td', { class: 'td left zg-num' }, String(counts.vpn)),
			]),
			E('tr', { class: 'tr' }, [
				E('td', { class: 'td left' }, _('Direct / DPI (direct-dpi.txt)')),
				E('td', { class: 'td left zg-num' }, String(counts.direct)),
			]),
			E('tr', { class: 'tr' }, [
				E('td', { class: 'td left' }, _('AutoHostList (autohostlist.txt)')),
				E('td', { class: 'td left zg-num' }, String(counts.auto)),
			])
		])
	]));

	var btnRow = E('div', { class: 'zg-actions' }, [
		E('button', {
			class: 'cbi-button cbi-button-neutral zg-btn zg-btn-neutral',
			click: function(ev) {
				if (!confirm(_('Clear the learned autohostlist (autohostlist.txt)?')))
					return;
				ev.target.blur();
				ev.target.disabled = true;
				fs.write(ZGUARD_DIR + '/autohostlist.txt', '').then(function() {
					return L.resolveDefault(callInitAction('zguard', 'reload'), null);
				}).then(function() {
					ui.addNotification(_('Z-Guard'), E('p', _('AutoHostList cleared.')), 'info');
					window.location.reload();
				}, function(e) {
					ui.addNotification(_('Z-Guard'), E('p', _('Failed to clear autohostlist: %s').format(e)), 'error');
					ev.target.disabled = false;
				});
			}
		}, _('Clear autohostlist')),
		E('button', {
			class: 'cbi-button cbi-button-action zg-btn zg-btn-primary',
			click: function(ev) {
				if (!confirm(_('Restart the Z-Guard service?')))
					return;
				ev.target.blur();
				ev.target.disabled = true;
				callInitAction('zguard', 'restart').then(function() {
					ui.addNotification(_('Z-Guard'), E('p', _('Service restart requested.')), 'info');
					return new Promise(function(resolve) {
						window.setTimeout(resolve, 1800);
					}).then(function() {
						window.location.reload();
					});
				}, function(e) {
					ui.addNotification(_('Z-Guard'), E('p', _('Restart failed: %s').format(e)), 'error');
					ev.target.disabled = false;
				});
			}
		}, _('Restart Z-Guard'))
	]);
	wrapper.appendChild(btnRow);

	if (lastLog && lastLog.trim() !== '') {
		wrapper.appendChild(E('div', { class: 'zg-card' }, [
			E('div', { class: 'zg-card-title' }, _('Last client log (/tmp/zguard-last.log)')),
			E('pre', { class: 'zg-log' }, lastLog.trim())
		]));
	}

	return wrapper;
}

return view.extend({
	load: function() {
		return uci.load('zguard').then(function() {
			var ifname = uci.get('zguard', 'main', 'ifname') || 'zg0';
			return Promise.all([
				getServiceStatus(),
				L.resolveDefault(callDeviceStatus(ifname), null),
				L.resolveDefault(fs.read(ZGUARD_DIR + '/vpn-domains.txt'), ''),
				L.resolveDefault(fs.read(ZGUARD_DIR + '/direct-dpi.txt'), ''),
				L.resolveDefault(fs.read(ZGUARD_DIR + '/autohostlist.txt'), ''),
				L.resolveDefault(fs.read(ZGUARD_DIR + '/smart-dns-domains.txt'), ''),
				L.resolveDefault(fs.read(ZGUARD_DIR + '/dpi-config.lua'), ''),
				L.resolveDefault(fs.read('/tmp/zguard-last.log'), '')
			]);
		});
	},

	render: function(data) {
		var status = data[0],
		    dev = data[1],
		    vpnDomains = data[2] || '',
		    directDpiDomains = data[3] || '',
		    autoDomains = data[4] || '',
		    smartDomains = data[5] || '',
		    dpiConfig = data[6] || '',
		    lastLog = data[7] || '';

		var map, section, o;

		map = new form.Map('zguard', _('Z-Guard v2.7.0 (Z-Guardian)'),
			_('Routes selected domains or all traffic through the obfuscated Z-Guard tunnel.'));

		section = map.section(form.NamedSection, 'main', 'zguard', _('Tunnel & Routing'));
		section.addremove = false;

		section.option(form.Flag, 'enabled', _('Enabled'),
			_('Start the Z-Guard client with the settings below.'));

		o = section.option(form.Value, 'link', _('Connection link'),
			_('Paste the zguard:// link issued by the server. Leave empty to reuse the stored profile.'));
		o.validate = function(section_id, value) {
			if (value === '')
				return true;
			if (!value.match(/^zguard:\/\/\S+$/))
				return _('Expected a zguard:// link');
			return true;
		};

		o = section.option(form.ListValue, 'mode', _('Routing mode'),
			_('Split routes only VPN domains and profile subnets; Full routes all LAN/router traffic through the tunnel.'));
		o.value('split', _('Split (listed domains + subnets)'));
		o.value('full', _('Full tunnel'));

		o = section.option(form.ListValue, 'transport', _('Transport'),
			_('Auto follows the profile; other values override it.'));
		o.value('auto', _('Auto (from profile)'));
		o.value('icmp_cgnat', _('ICMP + wgobfs (CGNAT)'));
		o.value('udp_wgobfs', _('UDP + wgobfs'));

		o = section.option(form.ListValue, 'engine', _('WireGuard engine'),
			_('Auto uses kernel kmod-wireguard if available, otherwise falls back to userspace gotatun.'));
		o.value('auto', _('Auto (kernel kmod-wireguard if available)'));
		o.value('kernel', _('Kernel (kmod-wireguard)'));
		o.value('userspace', _('Userspace (gotatun)'));
		o.default = 'auto';

		o = section.option(form.Flag, 'router_nat', _('Masquerade & Forward LAN'),
			_('Allow LAN clients to route through the tunnel (nftables/iptables forward + masquerade + MSS clamp).'));
		o.default = '1';

		o = section.option(form.Flag, 'dpi', _('DPI bypass & AutoHostList (NFQUEUE)'),
			_('Uses nftables (kmod-nft-queue) when available, otherwise an iptables NFQUEUE fallback. Applies dpi-config.lua to direct-dpi.txt and auto-learns blocked domains into autohostlist.txt.'));
		o.default = '1';

		o = section.option(form.Flag, 'dns_redirect', _('Intercept router DNS (dnsmasq)'),
			_('Forward dnsmasq queries to Z-Guard DNS proxy in Split mode so domain routing works automatically for LAN clients.'));
		o.default = '1';

		o = section.option(form.Value, 'dns_listen', _('Local DNS listen address'),
			_('Address and port of the built-in DNS proxy, e.g. 127.0.0.1:5353.'));
		o.default = '127.0.0.1:5353';
		o.validate = function(section_id, value) {
			var m = value && value.match(/^(?:[^\s\[\]:]+|\[[0-9a-fA-F:.]+\]):(\d{1,5})$/);
			if (!m)
				return _('Expected address:port, e.g. 127.0.0.1:5353');
			var port = parseInt(m[1], 10);
			if (isNaN(port) || port < 1 || port > 65535)
				return _('Port must be between 1 and 65535');
			return true;
		};

		o = section.option(form.Value, 'upstream_dns', _('Direct upstream DNS'),
			_('Plain IPv4 DNS used for non-VPN domains in Split mode (avoids dnsmasq loops).'));
		o.default = '77.88.8.8';
		o.validate = function(section_id, value) {
			if (value === '')
				return true;
			var m = value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
			if (!m)
				return _('Expected IPv4 address, e.g. 77.88.8.8');
			for (var i = 1; i <= 4; i++) {
				if (parseInt(m[i], 10) > 255)
					return _('Expected valid IPv4 address (octets 0-255)');
			}
			return true;
		};

		o = section.option(form.Value, 'ifname', _('TUN interface name'),
			_('Linux TUN interface created by Z-Guard (default: zg0).'));
		o.default = 'zg0';
		o.validate = function(section_id, value) {
			if (!value || !value.match(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/))
				return _('Expected Linux interface name (1-15 chars: A-Za-z0-9_.-, e.g. zg0)');
			return true;
		};

		var listsSec = map.section(form.NamedSection, 'main', 'zguard', _('Domain Lists (/etc/zguard)'));
		listsSec.addremove = false;

		o = listsSec.option(form.TextValue, '_vpn_domains', _('VPN domains (vpn-domains.txt)'),
			_('One domain per line. In Split mode, resolved IPs are routed through the tunnel.'));
		o.rows = 8;
		o.cfgvalue = function() { return vpnDomains; };
		o.write = function(section_id, formvalue) {
			return writeAndReload(ZGUARD_DIR + '/vpn-domains.txt', formvalue);
		};
		o.remove = function() {};

		o = listsSec.option(form.TextValue, '_direct_dpi', _('Direct + DPI bypass (direct-dpi.txt)'),
			_('One domain per line. Opened directly with NFQUEUE TLS/QUIC DPI bypass.'));
		o.rows = 6;
		o.cfgvalue = function() { return directDpiDomains; };
		o.write = function(section_id, formvalue) {
			return writeAndReload(ZGUARD_DIR + '/direct-dpi.txt', formvalue);
		};
		o.remove = function() {};

		o = listsSec.option(form.TextValue, '_auto_domains', _('AutoHostList (autohostlist.txt)'),
			_('Automatically learned domains when TLS/SYN stalls are detected.'));
		o.rows = 6;
		o.cfgvalue = function() { return autoDomains; };
		o.write = function(section_id, formvalue) {
			return writeAndReload(ZGUARD_DIR + '/autohostlist.txt', formvalue);
		};
		o.remove = function() {};

		o = listsSec.option(form.TextValue, '_smart_domains', _('Smart DNS domains (smart-dns-domains.txt)'),
			_('One domain per line. Resolved via Smart DNS when configured in the profile.'));
		o.rows = 6;
		o.cfgvalue = function() { return smartDomains; };
		o.write = function(section_id, formvalue) {
			return writeAndReload(ZGUARD_DIR + '/smart-dns-domains.txt', formvalue);
		};
		o.remove = function() {};

		var dpiSec = map.section(form.NamedSection, 'main', 'zguard', _('DPI Strategy (dpi-config.lua)'));
		dpiSec.addremove = false;

		o = dpiSec.option(form.TextValue, '_dpi_config', _('DPI config (dpi-config.lua)'),
			_('Supports BOTH zapret v1 legacy CLI (.bat/winws/nfqws flags: --wf-tcp, --dpi-desync, --dpi-desync-fooling, --hostlist-domains, etc.) AND zapret2/Lua (zapret2 = [[...]], --lua-desync=...). Paste either format directly.'));
		o.depends('dpi', '1');
		o.rows = 16;
		o.cfgvalue = function() { return dpiConfig; };
		o.write = function(section_id, formvalue) {
			return writeAndReload(ZGUARD_DIR + '/dpi-config.lua', formvalue);
		};
		o.remove = function() {};

		var counts = {
			vpn: countEntries(vpnDomains),
			direct: countEntries(directDpiDomains),
			auto: countEntries(autoDomains)
		};

		return Promise.all([
			renderStatus(status, dev, counts, lastLog),
			map.render()
		]).then(function(nodes) {
			return nodes;
		});
	}
});
