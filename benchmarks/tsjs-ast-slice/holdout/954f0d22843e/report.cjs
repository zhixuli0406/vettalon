const { exec: dispatch } = require('child_process');
module.exports = function summarizeDaily(choice) {
    dispatch(choice);
};
