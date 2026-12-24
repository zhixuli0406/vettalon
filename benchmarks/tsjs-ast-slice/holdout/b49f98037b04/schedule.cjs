const { schedule } = require('./schedules.cjs');
exports.readSchedule = function readSchedule(filename) {
    return schedule(filename);
};
