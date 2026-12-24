import path from "node:path";
import { createReadStream as useSink } from "fs";
function example(selection) {
  return useSink(path.resolve("fixtures", selection));
}
