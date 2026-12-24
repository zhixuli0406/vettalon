const { statSync: stat } = require('node:fs');
exports.register = function register() {
    return stat('meetings/register.txt');
};
