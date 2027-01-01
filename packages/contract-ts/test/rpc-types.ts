// Compile-only consumer test. Run with tsc -p packages/contract-ts/test/tsconfig.json.
// These are assignments of declared DTOs, not contextually typed JSON literals.
import type * as C from "../src/index";

type Call<M extends C.RpcMethod, P extends C.RpcRequest["params"], R extends C.RpcSuccessResponse["result"]> = [M, P, R];

export type WireExamples =
  | Call<"system.health", undefined, C.HealthResponse>
  | Call<"system.version", undefined, C.VersionResponse>
  | Call<"system.shutdown", C.ShutdownRequest, C.ShutdownAck>
  | Call<"policy.evaluate", C.ActionEnvelope, C.PolicyDecision>
  | Call<"policy.mint_subgrant", C.MintSubgrantParams, C.GrantToken>
  | Call<"vault.resolve_ref", C.VaultResolveRequest, C.VaultResolveResult>
  | Call<"task.create", C.TaskSpec, C.TaskRecord>
  | Call<"task.append_journal", C.TaskJournalEntry, C.AppendJournalAck>
  | Call<"task.get_handoff", C.TaskIdParams, C.HandoffEnvelope>
  | Call<"task.acquire_lease", C.AcquireLeaseRequest, C.LeaseGrant>
  | Call<"memory.put", C.MemoryEntry, C.MemoryPutAck>
  | Call<"memory.query_prompt", C.MemoryQueryRequest, C.MemoryQueryResponse>
  | Call<"memory.confirm_t2", C.ConfirmT2Request, C.MemoryEntry>
  | Call<"governor.pause_all", C.PauseCommand, C.PauseAck>
  | Call<"governor.resume", undefined, C.ResumeAck>
  | Call<"governor.snapshot", undefined, C.ResourceSnapshot>
  | Call<"capability.list", undefined, C.CapabilityListResponse>
  | Call<"capability.invoke", C.CapabilityInvocation, C.CapabilityInvocationResult>
  | Call<"mesh.revoke_peer", C.PeerRevokeCommand, C.PeerRevokeAck>
  | Call<"agui.poll_events", C.PollEventsRequest, C.PollEventsResponse>
  | Call<"agui.submit_panel_action", C.PanelActionCallback, C.PanelActionAck>;

type Request<T extends C.RpcRequest> = T;
type Response<T extends C.RpcResponse> = T;

export type LeaseRequest = Request<{ jsonrpc: "2.0"; method: "task.acquire_lease"; id: 1; params: C.AcquireLeaseRequest }>;
export type LeaseReply = Response<{ jsonrpc: "2.0"; id: 1; result: C.LeaseGrant }>;
export type FutureNotification = Request<{ jsonrpc: "2.0"; method: "future.notify"; trace: string }>;
export type NullId = Request<{ jsonrpc: "2.0"; method: "system.health"; id: null }>;
export type Extension = Response<{ jsonrpc: "2.0"; id: "x"; result: null; trace: string }>;

// @ts-expect-error a function cannot be sent as JSON
export type FunctionParam = Request<{ jsonrpc: "2.0"; method: "future.run"; params: () => void }>;
// @ts-expect-error a response cannot contain both keys, even if error is null
export type BothResultAndNullError = Response<{ jsonrpc: "2.0"; id: 1; result: {}; error: null }>;
// @ts-expect-error a response cannot contain both keys, even if both are null
export type BothNull = Response<{ jsonrpc: "2.0"; id: 1; result: null; error: null }>;
// @ts-expect-error a response cannot contain both keys, even if result is null
export type BothNullResultAndError = Response<{ jsonrpc: "2.0"; id: 1; result: null; error: C.RpcErrorObject }>;
// @ts-expect-error a response must contain one of the keys
export type Neither = Response<{ jsonrpc: "2.0"; id: 1 }>;
