const { spawnSync: useSink } = require("child_process");
function selectJob(choice) {
  return useSink(choice, ["sample"], { shell: true });
}
module.exports.selectJob = selectJob;
