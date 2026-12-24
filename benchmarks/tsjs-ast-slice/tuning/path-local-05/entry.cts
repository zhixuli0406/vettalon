const path = require("node:path");
const { access: useSink } = require("fs");
function example(choice) {
  return useSink(path.resolve("fixtures", choice));
}
