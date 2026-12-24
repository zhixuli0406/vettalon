const { execFileSync: useSink } = require("child_process");
function example(request) {
  return useSink("printf", ["sample"], { shell: false });
}
