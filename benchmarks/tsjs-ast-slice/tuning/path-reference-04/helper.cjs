const { stat: useSink } = require("node:fs/promises");
function readAsset(request) {
  return useSink("fixtures/sample.txt");
}
module.exports.readAsset = readAsset;
