const keys = ["runId", "repositoryId", "baseCommit", "commit", "gitTree", "snapshotSha256", "policySha256", "operationId"];
const id = /^[A-Za-z0-9_-]{1,128}$/;
const repo = /^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9_.:/-]{1,200}$/;
const object = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const digest = /^[a-f0-9]{64}$/;
function request(p) {
  if (!p || typeof p !== "object" || Array.isArray(p) || Object.keys(p).length !== keys.length + 1 ||
    !Object.hasOwn(p, "version") || p.version !== 1 ||
    !keys.every(key => Object.hasOwn(p, key) && typeof p[key] === "string") ||
    !id.test(p.runId) || !id.test(p.operationId) || !repo.test(p.repositoryId) ||
    !["baseCommit", "commit", "gitTree"].every(key => object.test(p[key])) ||
    !["snapshotSha256", "policySha256"].every(key => digest.test(p[key]))) {
    throw new Error("Invalid scope");
  }
  return Object.freeze(Object.fromEntries(keys.map(key => [key, p[key]])));
}
export function registerWorkflowReports(api, { enabled = false, resolveAuthorizedOwner } = {}) {
  if (!enabled) return;
  if (typeof resolveAuthorizedOwner !== "function") throw new Error("Workflow report authority is unavailable");
  for (const [verb, scope] of [["start", "operator.write"], ["get", "operator.read"]]) {
    api.registerGatewayMethod("clawscan.workflowReport." + verb, async (ctx) => {
      let input;
      try { input = request(ctx.params); } catch {
        ctx.respond(false, undefined, { code: "INVALID_REQUEST", message: "Invalid workflow report scope" }); return;
      }
      try {
        // Only trusted app bootstrap provides this factory. It captures current Gateway
        // request authority and resolves the actual approved app operation for this run.
        const owner = await resolveAuthorizedOwner(ctx, input, verb);
        if (!owner || typeof owner[verb] !== "function") throw new Error("No owner");
        const result = await owner[verb](input);
        if (verb === "get" && result === null) { ctx.respond(true, null); return; }
        if (!result || result.appId !== "clawscan" || !digest.test(result.appJobId) ||
          !keys.every(key => result[key] === input[key]) ||
          !["queued", "running", "completed", "failed", "incomplete"].includes(result.status)) throw new Error("Unbound receipt");
        const publicResult = { version: 1, ...input, appId: result.appId, appJobId: result.appJobId, status: result.status };
        if (result.reportSha256 !== undefined || result.evidenceRef !== undefined) {
          if (!digest.test(result.reportSha256) || result.evidenceRef !== "clawscan:" + result.appJobId) throw new Error("Unbound report");
          publicResult.reportSha256 = result.reportSha256; publicResult.evidenceRef = result.evidenceRef;
        }
        if (result.status === "completed") {
          if (!["clean", "findings"].includes(result.outcome) || !publicResult.reportSha256) throw new Error("Unbound verdict");
          publicResult.outcome = result.outcome;
        }
        ctx.respond(true, publicResult);
      } catch {
        ctx.respond(false, undefined, { code: "UNAVAILABLE", message: "Workflow report is unavailable for this request" });
      }
    }, { scope });
  }
}
