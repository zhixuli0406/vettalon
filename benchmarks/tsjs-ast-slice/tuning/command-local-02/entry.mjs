import { spawn as useSink } from "node:child_process";
function example(source) {
  return useSink("printf", ["sample"], { shell: false });
}
