const summarize = require('./report.cjs');
module.exports = function daily(selection) {
    return summarize(selection);
};
