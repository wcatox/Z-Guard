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

function renderStatus(status, dev) {
	var running = (status != null && status.running === true),
	    enabled = (uci.get('zguard', 'main', 'enabled') === '1');

	if (running) {
		var stats = '';
		if (dev && dev.statistics) {
			stats = ' | RX: ' + formatBytes(dev.statistics.rx_bytes) +
			        ' / TX: ' + formatBytes(dev.statistics.tx_bytes);
		}
		return E('div', { class: 'alert-message success' },
			_('Z-Guard is running.') + stats);
	}

	if (enabled)
		return E('div', { class: 'alert-message warning' },
			_('Z-Guard is enabled but not running. Check the profile at /etc/zguard/profile.json and logread -e zguard.'));

	return E('div', { class: 'alert-message notice' }, _('Z-Guard is disabled.'));
}

return view.extend({
	load: function() {
		return uci.load('zguard').then(function() {
			var ifname = uci.get('zguard', 'main', 'ifname') || 'zg0';
			return Promise.all([
				getServiceStatus(),
				L.resolveDefault(callDeviceStatus(ifname), null),
				L.resolveDefault(fs.read('/etc/zguard/vpn-domains.txt'), ''),
				L.resolveDefault(fs.read('/etc/zguard/direct-dpi.txt'), ''),
				L.resolveDefault(fs.read('/etc/zguard/autohostlist.txt'), ''),
				L.resolveDefault(fs.read('/etc/zguard/smart-dns-domains.txt'), '')
			]);
		});
	},

	render: function(data) {
		var status = data[0],
		    dev = data[1],
		    vpnDomains = data[2] || '',
		    directDpiDomains = data[3] || '',
		    autoDomains = data[4] || '',
		    smartDomains = data[5] || '';

		var map, section, o;

		map = new form.Map('zguard', _('Z-Guard'),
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

		o = section.option(form.Flag, 'router_nat', _('Masquerade & Forward LAN'),
			_('Allow LAN clients to route through the tunnel (nftables forward + masquerade + MSS clamp).'));
		o.default = '1';

		o = section.option(form.Flag, 'dpi', _('DPI bypass & AutoHostList (NFQUEUE)'),
			_('Requires kmod-nft-queue. Applies dpi-config.lua to direct-dpi.txt and auto-learns blocked domains into autohostlist.txt.'));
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
			return fs.write('/etc/zguard/vpn-domains.txt', (formvalue || '').replace(/\r\n/g, '\n'));
		};
		o.remove = function() {};

		o = listsSec.option(form.TextValue, '_direct_dpi', _('Direct + DPI bypass (direct-dpi.txt)'),
			_('One domain per line. Opened directly with NFQUEUE TLS/QUIC DPI bypass.'));
		o.rows = 6;
		o.cfgvalue = function() { return directDpiDomains; };
		o.write = function(section_id, formvalue) {
			return fs.write('/etc/zguard/direct-dpi.txt', (formvalue || '').replace(/\r\n/g, '\n'));
		};
		o.remove = function() {};

		o = listsSec.option(form.TextValue, '_auto_domains', _('AutoHostList (autohostlist.txt)'),
			_('Automatically learned domains when TLS/SYN stalls are detected.'));
		o.rows = 6;
		o.cfgvalue = function() { return autoDomains; };
		o.write = function(section_id, formvalue) {
			return fs.write('/etc/zguard/autohostlist.txt', (formvalue || '').replace(/\r\n/g, '\n'));
		};
		o.remove = function() {};

		o = listsSec.option(form.TextValue, '_smart_domains', _('Smart DNS domains (smart-dns-domains.txt)'),
			_('One domain per line. Resolved via Smart DNS when configured in the profile.'));
		o.rows = 6;
		o.cfgvalue = function() { return smartDomains; };
		o.write = function(section_id, formvalue) {
			return fs.write('/etc/zguard/smart-dns-domains.txt', (formvalue || '').replace(/\r\n/g, '\n'));
		};
		o.remove = function() {};

		return Promise.all([
			renderStatus(status, dev),
			map.render()
		]).then(function(nodes) {
			return nodes;
		});
	}
});
