import test from "node:test";
import assert from "node:assert/strict";
import { registerWorkflowReports } from "./workflow-report.mjs";
const hash = "a".repeat(64);
const input = { version: 1, runId:"run", repositoryId:"local:repo", baseCommit:hash, commit:hash, gitTree:hash, snapshotSha256:hash, policySha256:hash, operationId:"job" };
test("default-off, strict schema, trusted owner, exact redacted receipt", async () => {
 const methods = new Map(); const api={registerGatewayMethod(n,f,o){ methods.set(n,[f,o]); }};
 registerWorkflowReports(api); assert.equal(methods.size,0);
 let calls=0;
 registerWorkflowReports(api,{enabled:true,resolveAuthorizedOwner(ctx){
   if(!ctx.user) return null;
   return {get(){return null;},start(p){calls++;assert.equal(Object.hasOwn(p,"version"),false);return {...p,appId:"clawscan",appJobId:hash,status:"completed",outcome:"clean",reportSha256:hash,evidenceRef:"clawscan:"+hash,privateRaw:"not public"};}};
 }});
 const [handler,opts]=methods.get("clawscan.workflowReport.start");
 assert.equal(opts.scope,"operator.write"); assert.equal(methods.get("clawscan.workflowReport.get")[1].scope,"operator.read");
 const invoke=async (params,user)=>{let response;await handler({params,user,respond(...args){response=args;}});return response;};
 assert.equal((await invoke({...input,path:"/tmp"},true))[0],false);
 assert.equal((await invoke({...input,version:2},true))[0],false);
 const {version,...missingVersion}=input;assert.equal((await invoke(missingVersion,true))[0],false);
 assert.equal((await invoke(input,false))[0],false);
 const [ok,result]=await invoke(input,true);
 assert.equal(ok,true);assert.equal(result.version,1);assert.equal(calls,1);assert.equal(result.privateRaw,undefined);
 let polled; await methods.get("clawscan.workflowReport.get")[0]({params:input,user:true,respond(...args){polled=args;}});assert.deepEqual(polled,[true,null]);
});
