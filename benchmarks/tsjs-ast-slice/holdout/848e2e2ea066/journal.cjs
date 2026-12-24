const { readdir: list } = require('node:fs/promises');
module.exports = { notes: (entry) => list(entry) };
