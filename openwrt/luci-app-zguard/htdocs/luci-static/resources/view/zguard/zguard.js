'use strict';
'require fs';
'require rpc';
'require uci';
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
	var units = ['B', 'KiB', 'MiB', 'GiB'];
	var i = Math.floor(Math.log(bytes) / Math.log(1024));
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

	var wrapper = E('div', { class: 'iface-wrapper' });
	var banner;

	if (running) {
		var stats = '';
		if (dev && dev.statistics) {
			stats = ' | RX: ' + formatBytes(dev.statistics.rx_bytes) +
			        ' / TX: ' + formatBytes(dev.statistics.tx_bytes);
		}
		banner = E('div', { class: 'alert-message success' },
			_('Z-Guard is running.') + stats);
	} else if (enabled) {
		banner = E('div', { class: 'alert-message warning' },
			_('Z-Guard is enabled but not running. Check the profile at /etc/zguard/profile.json and logread -e zguard.'));
	} else {
		banner = E('div', { class: 'alert-message notice' }, _('Z-Guard is disabled.'));
	}

	wrapper.appendChild(banner);

	wrapper.appendChild(E('table', { class: 'table cbi-section-table' }, [
		E('tr', { class: 'tr table-titles' }, [
			E('th', { class: 'th left', colspan: '2' }, _('Domain counts (/etc/zguard)')),
		]),
		E('tr', { class: 'tr' }, [
			E('td', { class: 'td left' }, _('VPN (vpn-domains.txt)')),
			E('td', { class: 'td left' }, String(counts.vpn)),
		]),
		E('tr', { class: 'tr' }, [
			E('td', { class: 'td left' }, _('Direct / DPI (direct-dpi.txt)')),
			E('td', { class: 'td left' }, String(counts.direct)),
		]),
		E('tr', { class: 'tr' }, [
			E('td', { class: 'td left' }, _('AutoHostList (autohostlist.txt)')),
			E('td', { class: 'td left' }, String(counts.auto)),
		])
	]));

	var btnRow = E('div', { class: 'right' }, [
		E('button', {
			class: 'cbi-button cbi-button-neutral',
			click: function(ev) {
				if (!confirm(_('Clear the learned autohostlist (autohostlist.txt)?')))
					return;
				ev.target.blur();
				ev.target.disabled = true;
				fs.write(ZGUARD_DIR + '/autohostlist.txt', '').then(function() {
					L.notice(_('Z-Guard'), _('AutoHostList cleared.'));
					return L.refresh();
				}, function(e) {
					L.notice(_('Z-Guard'), _('Failed to clear autohostlist: %s').format(e));
					ev.target.disabled = false;
				});
			}
		}, _('Clear autohostlist')),
		E('button', {
			class: 'cbi-button cbi-button-action',
			click: function(ev) {
				if (!confirm(_('Restart the Z-Guard service?')))
					return;
				ev.target.blur();
				ev.target.disabled = true;
				callInitAction('zguard', 'restart').then(function() {
					L.notice(_('Z-Guard'), _('Service restart requested.'));
					return new Promise(function(resolve) {
						window.setTimeout(resolve, 1800);
					}).then(function() {
						return L.refresh();
					});
				}, function(e) {
					L.notice(_('Z-Guard'), _('Restart failed: %s').format(e));
					ev.target.disabled = false;
				});
			}
		}, _('Restart Z-Guard'))
	]);
	wrapper.appendChild(btnRow);

	if (lastLog && lastLog.trim() !== '') {
		wrapper.appendChild(E('div', { style: 'margin-top: 10px;' }, [
			E('div', { style: 'font-weight: 600; margin-bottom: 4px;' }, _('Last client log (/tmp/zguard-last.log)')),
			E('pre', {
				style: 'max-height: 180px; overflow: auto; font-size: 12px; padding: 8px; border-radius: 4px; border: 1px solid var(--border-color-medium, #444);'
			}, lastLog.trim())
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

		map = new form.Map('zguard', _('Z-Guard v1.2.0'),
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
			if (!value || !value.match(/^[^\s\[\]]+:\d{1,5}$|^\[[0-9a-fA-F:.]+\]:\d{1,5}$/))
				return _('Expected address:port, e.g. 127.0.0.1:5353');
			return true;
		};

		o = section.option(form.Value, 'upstream_dns', _('Direct upstream DNS'),
			_('Plain IPv4 DNS used for non-VPN domains in Split mode (avoids dnsmasq loops).'));
		o.default = '77.88.8.8';
		o.validate = function(section_id, value) {
			if (value === '')
				return true;
			if (!value.match(/^\d{1,3}(\.\d{1,3}){3}$/))
				return _('Expected IPv4 address, e.g. 77.88.8.8');
			return true;
		};

		o = section.option(form.Value, 'ifname', _('TUN interface name'),
			_('Linux TUN interface created by Z-Guard (default: zg0).'));
		o.default = 'zg0';

		var listsSec = map.section(form.NamedSection, 'main', 'zguard', _('Domain Lists (/etc/zguard)'));
		listsSec.addremove = false;

		o = listsSec.option(form.TextValue, '_vpn_domains', _('VPN domains (vpn-domains.txt)'),
			_('One domain per line. In Split mode, resolved IPs are routed through the tunnel.'));
		o.rows = 8;
		o.cfgvalue = function() { return vpnDomains; };
		o.write = function(section_id, formvalue) {
			return fs.write(ZGUARD_DIR + '/vpn-domains.txt', (formvalue || '').replace(/\r\n/g, '\n'));
		};
		o.remove = function() {};

		o = listsSec.option(form.TextValue, '_direct_dpi', _('Direct + DPI bypass (direct-dpi.txt)'),
			_('One domain per line. Opened directly with NFQUEUE TLS/QUIC DPI bypass.'));
		o.rows = 6;
		o.cfgvalue = function() { return directDpiDomains; };
		o.write = function(section_id, formvalue) {
			return fs.write(ZGUARD_DIR + '/direct-dpi.txt', (formvalue || '').replace(/\r\n/g, '\n'));
		};
		o.remove = function() {};

		o = listsSec.option(form.TextValue, '_auto_domains', _('AutoHostList (autohostlist.txt)'),
			_('Automatically learned domains when TLS/SYN stalls are detected.'));
		o.rows = 6;
		o.cfgvalue = function() { return autoDomains; };
		o.write = function(section_id, formvalue) {
			return fs.write(ZGUARD_DIR + '/autohostlist.txt', (formvalue || '').replace(/\r\n/g, '\n'));
		};
		o.remove = function() {};

		o = listsSec.option(form.TextValue, '_smart_domains', _('Smart DNS domains (smart-dns-domains.txt)'),
			_('One domain per line. Resolved via Smart DNS when configured in the profile.'));
		o.rows = 6;
		o.cfgvalue = function() { return smartDomains; };
		o.write = function(section_id, formvalue) {
			return fs.write(ZGUARD_DIR + '/smart-dns-domains.txt', (formvalue || '').replace(/\r\n/g, '\n'));
		};
		o.remove = function() {};

		var dpiSec = map.section(form.NamedSection, 'main', 'zguard', _('DPI Strategy (dpi-config.lua)'));
		dpiSec.addremove = false;

		o = dpiSec.option(form.TextValue, '_dpi_config', _('DPI config (dpi-config.lua)'),
			_('zapret-style Lua strategy: TCP split/fake rules and UDP fake blobs applied to direct-dpi.txt and the autohostlist.'));
		o.depends('dpi', '1');
		o.rows = 16;
		o.cfgvalue = function() { return dpiConfig; };
		o.write = function(section_id, formvalue) {
			return fs.write(ZGUARD_DIR + '/dpi-config.lua', (formvalue || '').replace(/\r\n/g, '\n'));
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
