import path from "node:path";
import { createReadStream as useSink } from "fs";
export function loadItem(selection) {
  return useSink(path.resolve("fixtures", selection));
}
