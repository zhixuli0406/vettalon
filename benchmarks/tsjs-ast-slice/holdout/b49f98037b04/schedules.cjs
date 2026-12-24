const { readFileSync: read } = require('node:fs');
const path = require('node:path');
const base = path.resolve('schedules');
module.exports.schedule = function calendar(filename) {
    const resolved = path.resolve(base, filename);
    const relative = path.relative(base, resolved);
    if (!relative.startsWith('..') && !path.isAbsolute(relative)) {
        return read(resolved);
    }
};
