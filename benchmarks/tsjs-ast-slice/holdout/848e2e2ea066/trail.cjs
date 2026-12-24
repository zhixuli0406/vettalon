const { notes: extract } = require('./journal.cjs');
exports.trailNotes = function trailNotes(request) {
    return extract(request.entry);
};
