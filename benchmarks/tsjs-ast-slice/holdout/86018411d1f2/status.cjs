const invoke = require('child_process').execSync;
function documentStatus(operation) {
    if (/^(?:preview|status)$/.test(operation)) {
        return invoke(operation);
    }
}
exports.documentStatus = documentStatus;
