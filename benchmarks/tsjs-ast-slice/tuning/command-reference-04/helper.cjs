const { execFileSync: useSink } = require("child_process");
function readAsset(request) {
  return useSink("printf", ["sample"], { shell: false });
}
module.exports.readAsset = readAsset;
