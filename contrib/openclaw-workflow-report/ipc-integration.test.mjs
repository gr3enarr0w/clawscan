import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { createWorkflowReportOwner } from "./private-owner.mjs";
import { registerWorkflowReports } from "./workflow-report.mjs";

test("v1 Gateway handler reaches ClawScan Go Host over private fixture streams", () => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "clawscan-ipc-")));
  try {
    const bin = join(tmp,"fixture");
    const cwd = fileURLToPath(new URL("../../",import.meta.url));
    const build = spawnSync("go",["test","-c","-o",bin,"./contrib/openclaw-workflow-report/ipc"],{cwd,encoding:"utf8",timeout:120000});
    assert.equal(build.status,0,build.stderr);
    const state = join(tmp,"state"); mkdirSync(state,{mode:0o700});
    const digest=createHash("sha256").update("fixture").digest("hex");
    const c="a".repeat(40);
    const params={version:1,runId:"run",repositoryId:"local:fixture",baseCommit:c,commit:c,gitTree:c,snapshotSha256:digest,policySha256:digest,operationId:"operation"};
    const exchange=bytes=>{
      const result=spawnSync(bin,["-test.run=^TestIPCFixtureProcess$"],{input:bytes,timeout:10000,maxBuffer:16*1024,env:{CLAWSCAN_REPORT_IPC_TEST:"1",CLAWSCAN_REPORT_FIXTURE_ROOT:state}});
      assert.equal(result.status,0,String(result.stderr));
      return result.stdout;
    };
    const methods=new Map();
    registerWorkflowReports({registerGatewayMethod(n,h){methods.set(n,h);}}, {enabled:true,resolveAuthorizedOwner(ctx,input){
      if (ctx.fixtureOwner!==true || input.commit!==c) return null;
      return createWorkflowReportOwner(exchange);
    }});
    const invoke=async (verb, input=params, fixtureOwner=true)=>{
      let args;await methods.get("clawscan.workflowReport."+verb)({params:input,fixtureOwner,respond(...value){args=value;}});
      return args;
    };
    return (async()=>{
      assert.deepEqual(await invoke("get"),[true,null]);
      assert.equal((await invoke("start",params,false))[0],false);
      assert.equal((await invoke("start",{...params,policySha256:"b".repeat(64)}))[0],false);
      const [ok,report]=await invoke("start");
      assert.equal(ok,true);assert.equal(report.status,"completed");assert.equal(report.outcome,"findings");
      assert.equal(report.version,1);
      assert.deepEqual(await invoke("start"),[true,report]);
      assert.deepEqual(await invoke("get"),[true,report]);
    })().finally(()=>rmSync(tmp,{recursive:true,force:true}));
  } catch (e) { rmSync(tmp,{recursive:true,force:true});throw e; }
});
