const maxFrame = 16 * 1024;

// The trusted app bootstrap supplies exchange. It must establish a private
// stream bound to the current Gateway owner/grant and close the request at EOF.
// There is no Gateway-callable executable, argv, path, or authority factory.
export function createWorkflowReportOwner(exchange) {
  if (typeof exchange !== "function") throw new TypeError("Private report exchange required");
  async function call(method, scope) {
    const input = Buffer.from(JSON.stringify({version: 1, method, scope}), "utf8");
    if (input.length > maxFrame) throw new Error("Oversized report request");
    const output = await exchange(input);
    if (!Buffer.isBuffer(output) || output.length > maxFrame) throw new Error("Invalid report transport");
    const result = JSON.parse(output.toString("utf8"));
    if (!result || result.version !== 1 || !Object.hasOwn(result,"report") ||
      !Object.keys(result).every(key=>key==="version" || key==="report" || key==="error") ||
      Object.hasOwn(result,"error") || (result.report === null && method !== "get")) {
      throw new Error("Report transport rejected request");
    }
    return result.report;
  }
  return Object.freeze({start: scope=>call("start",scope), get: scope=>call("get",scope)});
}
