const { spawnSync: useSink } = require("child_process");
function example(choice) {
  return useSink(choice, ["sample"], { shell: true });
}
