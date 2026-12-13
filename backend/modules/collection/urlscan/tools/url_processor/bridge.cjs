'use strict';
const fs = require('fs');
const net = require('net');
const tldts = require('./tldts.cjs');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
function processURL(original) {
    try {
        if (typeof original !== 'string' || !original.length) throw new Error('URL must be a nonempty string');
        if (/[\x00-\x20\x7f]/.test(original)) throw new Error('URL contains whitespace/control characters');
        if (!/^https?:\/\//i.test(original)) throw new Error('Only absolute HTTP(S) URLs are accepted');
        const parsed = new URL(original);
        const host = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
        if (!host) throw new Error('Missing hostname');
        if (!net.isIP(host)) {
            if (host.length > 253 || host.split('.').some(label => !label.length || label.length > 63 || !/^[a-z0-9_-]+$/.test(label))) {
                throw new Error('Invalid hostname');
            }
        }
        // Remove a DNS root dot only in dedup identity. Preserve the source URL.
        parsed.hostname = net.isIP(host) === 6 ? '[' + host + ']' : host;
        parsed.hash = '';
        return {original_url: original, normalized_url: parsed.toString(), hostname: host,
                registered_domain: net.isIP(host) ? null : tldts.getDomain(host, {allowPrivateDomains: true}),
                error_reason: null};
    } catch (e) { return {original_url: original, error_reason: e.name + ': ' + e.message}; }
}
if (input.mode !== 'process' || !Array.isArray(input.urls)) throw new Error('Invalid bridge request');
process.stdout.write(JSON.stringify(input.urls.map(processURL)));
