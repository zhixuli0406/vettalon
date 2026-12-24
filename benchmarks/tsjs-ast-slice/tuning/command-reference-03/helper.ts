import { execSync as useSink } from "node:child_process";
export function loadItem(selection) {
  return useSink(selection);
}
