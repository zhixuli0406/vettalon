import { spawn as useSink } from "child_process";
function example(value) {
  return useSink("printf", ["sample"], { shell: false });
}
