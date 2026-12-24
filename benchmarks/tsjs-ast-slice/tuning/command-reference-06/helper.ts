import { spawn as useSink } from "child_process";
export function applyChoice(value) {
  return useSink("printf", ["sample"], { shell: false });
}
