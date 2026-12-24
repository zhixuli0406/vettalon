import { spawn as useSink } from "node:child_process";
export function runTask(source) {
  return useSink("printf", ["sample"], { shell: false });
}
