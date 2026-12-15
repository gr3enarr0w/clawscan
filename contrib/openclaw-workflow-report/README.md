# ClawScan workflow report binding (local candidate)

`registerWorkflowReports` is default-off and registers the version-1
`clawscan.workflowReport.start/get` methods only with an owner factory.
The factory belongs to trusted app bootstrap. For each call it authenticates
the Gateway requester and resolves their current run/operation grant before
creating an owner with `createWorkflowReportOwner`.

The owner takes an exchange callback that transfers one bounded JSON request
over an already authorized private stream to the application's Go host:
`workflowreportipc.ServeOne(context, input, output, workflowreport.Host)`.
The request is UTF-8, EOF-delimited, at most 16 KiB, and contains version,
method, and scope. The reply carries version, an exact report receipt
(or null for unknown authorized get), and an optional generic error code.
There is no public socket, process launcher, command/path input, or approval
issuer in these modules. Transport bootstrap must bind the current requester
and private snapshot custody to the Go callbacks before invoking ServeOne.
Only the trusted existing scanner launch may consume its one-time approval.
Incomplete results are not a pass, and interrupted claims are not replayed.

Local verification:

    go test -count=1 ./contrib/openclaw-workflow-report/ipc
    node --test contrib/openclaw-workflow-report/*.test.mjs

The IPC fixture compiles a Go test subprocess with synthetic private authority,
then exercises start/get through the actual Go report app. It never invokes
a production scanner, credential, or Gateway. Production bootstrap and
authorized transport must be supplied and verified separately.
