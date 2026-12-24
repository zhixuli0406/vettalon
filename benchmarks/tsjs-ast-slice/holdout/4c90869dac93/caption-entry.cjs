const captions = require('./captions.cjs');
exports.make = function create(selection) {
    return captions.render(selection);
};
