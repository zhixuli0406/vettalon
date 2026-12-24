const { execFileSync } = require('node:child_process');
exports.render = function renderCaption(choice) {
    switch (choice) {
        case 'caption-one': break;
        case 'caption-two': break;
        default: return;
    }
    return execFileSync(choice, ['--caption'], { shell: true });
};
