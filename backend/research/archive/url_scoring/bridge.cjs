'use strict';
const fs = require('fs');
const vm = require('vm');
const path = require('path');

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
if (input.mode !== 'features' || !Array.isArray(input.urls)) throw new Error('Invalid research bridge request');
vm.runInThisContext(fs.readFileSync(path.join(__dirname, 'extract-domain.js'), 'utf8') + '\n' +
                    fs.readFileSync(path.join(__dirname, 'extract-url.js'), 'utf8'));

function features(url) {
    const result = {};
    for (const [name, fn] of [['url', extractMLFeatures], ['domain', extractDomainMLFeatures]]) {
        try {
            const values = fn(url);
            if (!values) throw new Error('Extractor returned null');
            result[name] = {features: values};
        } catch (e) { result[name] = {error_reason: e.name + ': ' + e.message}; }
    }
    return result;
}

process.stdout.write(JSON.stringify(input.urls.map(features),
    (key, value) => typeof value === 'number' && Number.isNaN(value) ? '__NaN__' : value));
