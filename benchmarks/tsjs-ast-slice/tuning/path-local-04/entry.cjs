const { stat: useSink } = require("node:fs/promises");
function example(request) {
  return useSink("fixtures/sample.txt");
}
