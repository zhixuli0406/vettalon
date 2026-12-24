const path = require("node:path");
const { access: useSink } = require("fs");
function selectJob(choice) {
  return useSink(path.resolve("fixtures", choice));
}
module.exports.selectJob = selectJob;
