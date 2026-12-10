'use strict';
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

function getServiceStatus() {
	return L.resolveDefault(callServiceList('zguard'), {}).then(function(res) {
		try {
			return res['zguard']['instances']['zguard'];
		} catch (e) {
			return null;
		}
	});
}

function renderStatus(status) {
	var running = (status != null && status.running === true),
	    enabled = (uci.get('zguard', 'main', 'enabled') === '1');

	if (running)
		return E('div', { class: 'alert-message success' }, _('Z-Guard is running.'));

	if (enabled)
		return E('div', { class: 'alert-message warning' }, _('Z-Guard is enabled but not running. Check the profile at /etc/zguard/profile.json and the system log.'));

	return E('div', { class: 'alert-message notice' }, _('Z-Guard is disabled.'));
}

return view.extend({
	load: function() {
		return Promise.all([
			getServiceStatus(),
			uci.load('zguard')
		]);
	},

	render: function(data) {
		var map, section;

		map = new form.Map('zguard', _('Z-Guard'),
			_('Routes selected domains through the obfuscated Z-Guard tunnel.'));

		section = map.section(form.NamedSection, 'main', 'zguard', _('Tunnel'));
		section.addremove = false;

		var o;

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
			_('Split routes only the listed domains, full routes everything through the tunnel.'));
		o.value('split', _('Split (listed domains)'));
		o.value('full', _('Full tunnel'));

		o = section.option(form.ListValue, 'transport', _('Transport'),
			_('Auto follows the profile; other values override it.'));
		o.value('auto', _('Auto (from profile)'));
		o.value('icmp_cgnat', _('ICMP + wgobfs (CGNAT)'));
		o.value('udp_wgobfs', _('UDP + wgobfs'));

		section.option(form.Flag, 'router_nat', _('Masquerade LAN clients'),
			_('Share the tunnel with the rest of the LAN using NAT on the router.'));

		o = section.option(form.Value, 'dns_listen', _('Local DNS listen address'),
			_('Address and port of the built-in DNS proxy, e.g. 127.0.0.1:5353.'));
		o.validate = function(section_id, value) {
			if (!value || !value.match(/^[^\s\[\]]+:\d{1,5}$|^\[[0-9a-fA-F:.]+\]:\d{1,5}$/))
				return _('Expected address:port, e.g. 127.0.0.1:5353');
			return true;
		};

		return Promise.all([
			renderStatus(data[0]),
			map.render()
		]).then(function(nodes) {
			return nodes;
		});
	}
});
