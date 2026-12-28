// Call once per --raw response. Every view uses the same local snapshot.
export function createUsageViews({ meta, history, connections: scanned }) {
	const metrics = ['connections', 'upload_bytes', 'download_bytes', 'upload_packets', 'download_packets'];
	const connections = [];
	const users = new Map(), apps = new Map();
	const userApps = new Map(), userConnections = new Map();
	const zero = () => Object.fromEntries(metrics.map(k => [k, 0n]));

	function append(index, ip, row) {
		if (!index.has(ip))
			index.set(ip, []);
		index.get(ip).push(row);
	}

	function add(ip, app, state, source, counters) {
		const key = [ip, app.app_id, state].join('|');
		let row = users.get(key);
		if (!row) {
			row = { ip, app_id: app.app_id, app_name: app.app_name, state, history: zero(), live: zero() };
			users.set(key, row);
		}
		if (!row[source])
			row[source] = zero();
		for (const k of metrics)
			row[source][k] += BigInt(counters[k]);
	}

	for (const row of history)
		add(row.ip, row, row.state, 'history', row);

	for (const c of scanned) {
		if (!c.expired) {
			connections.push(c);
			append(userConnections, c.user_ip, c);
		}
		if (c.dpi_state === 'untracked' || c.user_ip == null || c.upload_dir == null)
			continue;
		const up = c.upload_dir === 0 ? c.original : c.reply;
		const down = c.upload_dir === 0 ? c.reply : c.original;
		if (up.bytes == null || down.bytes == null || up.packets == null || down.packets == null)
			continue;
		add(c.user_ip, c, c.dpi_state, c.expired ? 'settling' : 'live', {
			connections: 1, upload_bytes: up.bytes, download_bytes: down.bytes,
			upload_packets: up.packets, download_packets: down.packets
		});
	}

	// Compute application totals before filtering or paginating the user list.
	for (const row of users.values()) {
		const { app_id, app_name, state } = row;
		const key = [app_id, state].join('|');
		if (!apps.has(key))
			apps.set(key, { app_id, app_name, state, history: zero(), live: zero() });
		const app = apps.get(key);
		if (row.settling && !app.settling)
			app.settling = zero();
		for (const k of metrics) {
			app.history[k] += row.history[k];
			app.live[k] += row.live[k];
			if (row.settling)
				app.settling[k] += row.settling[k];
		}
	}

	function finish(row) {
		row.total = {};
		for (const k of metrics) {
			row.total[k] = String(row.history[k] + row.live[k] + (row.settling?.[k] ?? 0n));
			if (row.settling)
				row.settling[k] = String(row.settling[k]);
			row.history[k] = String(row.history[k]);
			row.live[k] = String(row.live[k]);
		}
		return row;
	}

	function rank(rows) {
		const bytes = row => BigInt(row.total.upload_bytes) + BigInt(row.total.download_bytes);
		const stateOrder = { matched: 1, unknown: 2, pending: 3 };
		return rows.sort((a, b) => {
			const diff = bytes(b) - bytes(a);
			if (diff)
				return diff > 0n ? 1 : -1;
			return a.app_id - b.app_id || stateOrder[a.state] - stateOrder[b.state];
		});
	}
	for (const row of users.values())
		append(userApps, row.ip, finish(row));
	for (const rows of userApps.values())
		rank(rows);

	function selectConnections({ ip, app_id, state, protocol } = {}) {
		const rows = ip === undefined ? connections : userConnections.get(ip) ?? [];
		if (app_id === undefined && state === undefined && protocol === undefined)
			return rows;
		return rows.filter(c => (app_id === undefined || c.app_id === app_id) &&
			(state === undefined || c.dpi_state === state) &&
			(protocol === undefined || c.protocol === protocol));
	}

	return { meta, apps: rank(Array.from(apps.values(), finish)), userApps, connections, selectConnections };
}
