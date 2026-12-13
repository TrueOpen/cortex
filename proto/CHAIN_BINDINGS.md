# Wire Bindings

## Unified devnet candidate (not a release)

go.mod pins `github.com/TrueOpen/wire v0.6.4-0.20261209143648-53cd64045a59`,
the pseudo-version of commit `53cd64045a5937233755e2383f20bf145b1a6f5b`
(unifying speech generation `TASK_TYPE_SPEECH_GENERATION = 8` /
`docs/ANCHOR_SPEECH_GENERATION_V1.md`, reference images
`docs/ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1.md`, LoRA
`docs/ANCHOR_DIFFUSION_LORA_V1.md`, offer-stage input read, and Worker bond
order-value rules). There is no `replace` line. **It moves to the release tag
before a release is cut.**

The pin lets `github.com/TrueOpen/wire/dispatch` decode
`TaskOrderV3.task_type` 8 (`TASK_TYPE_SPEECH_GENERATION`), which v0.6.3
refuses.

The generated bindings are **not** regenerated in bulk and still come from
`proto/testdata/wire-v0.6.3.binpb`, with one targeted candidate regeneration:
`proto/nexus/v1/dispatch.pb.go` carries the inline offer input of
`nexus.v1.DispatchOfferV1` (`inline_input = 3`; field 4 and the name
`inline_input_media_type` are reserved), generated from the pinned descriptor
with exactly that change applied and verified by
`applyCandidateDescriptorOverlay` in `internal/devex/chain_bindings_test.go`:
every other message and file must still equal the released descriptor.

**Development state, not mergeable as is.** The field lives in an untagged wire
commit, so `go.mod` carries `replace github.com/TrueOpen/wire => ../wire` and the
guard test accepts the overlay above. Before this is merged: tag the wire
release, pin it in `go.mod`, delete the `replace` line, put that release's
descriptor in `proto/testdata`, regenerate the bindings from it, and delete
`applyCandidateDescriptorOverlay` so the guard again compares against a
released descriptor only. Cortex carries task types as numbers on
every path it signs or hashes, and `internal/chainclient/bond_multiple.go`
reads `ServiceParamsV1.worker_bond_order_value_multiple` (field 29) from
`ProtoReflect()` or `GetUnknown()` until the bindings are regenerated from the
released descriptor. The released vectors in
`internal/wirevectors/testdata/v0.6.3` are unchanged; the speech vector file,
`task/anchor_speech_v1.json`, is vendored under
`internal/wirevectors/testdata/candidate-53cd640` with its SHA-256 pinned in
`internal/wirevectors/candidate.go`, and moves into the release fixture
directory with the tag.

The Qwen3-TTS vectors in `internal/imgvid/testdata/anchor_speech_qwen3tts_v1.json`
are the audio checker's own file (imgvid-check `tests/audio/vectors/`, pull
request #2). They differ from wire `53cd640`'s copy in the `notes` string only:
the checker moved `voice_prompt_malformed` to where every implementation
checks it. The cases are byte-for-byte the same.

## Released contract

Cortex consumes the descriptor of wire commit
`30d1b61e8c000532a02b5f48f923414c1999e4bb`, the **v0.6.3 release candidate**:
v0.6.2 plus the display-only node inventory report (`IngressAPI.ReportNodeInventory`,
`ListNodeInventories`, `GetNodeInventory`, wire docs/NODE_INVENTORY_REPORT.md).
Only `nexus/v1/ingress.pb.go` and `nexus/v1/nexusv1connect/ingress.connect.go`
change. go.mod pins the candidate's pseudo-version for verification; it moves
to the `v0.6.3` tag, whose `wire.binpb` must carry the same digest (the release
commit changes only the changelog), before this is merged.

v0.6.2 (tag commit `ac563a9ebbd72205adf0627c9c52caf1c874fe9a`) is the v0.6.1 contract plus the Verifier-panel audit flow
(`task/v1/anchor_panel.proto`, audit capability, Worker quota), two-step
sampling, and the proof verdict of a panel Verifier
(`ProofVerdictResultV1`, `ResultReceiptV3.proof_verdict` = 20). There is no
`replace` line.

This replaces the devnet-only pin of the fork tag
`v0.6.4-two-step-sampling.2` (commit
`3e7971972a8753b0ee59aab6dccd04256d25f0f5`). Against that tag, v0.6.2 drops
the retired `MsgSubmitAnchorPanelVote`, `MsgRequestAnchorReaudit` and the
`RETRY` panel round kind (number 2 is reserved), deprecates the
`VerificationParamsV1` panel fields the chain no longer reads (26-31), and
changes comments. Field numbers of every message Cortex reads or signs are
unchanged. Six generated files differ in content (`task/v1/anchor.pb.go`,
`anchor_panel.pb.go`, `msg_assignment.pb.go`, `params.pb.go`, `result.pb.go`,
`tx.pb.go`); no hand-written source needed a change.

The generation before the fork tag was built from `TrueOpen/wire` commit
`e365a4850d5276508aa3ec5cee0307b4ce5e6590` (e365a48, pseudo-version
`v0.5.2-0.20261105094325-e365a4850d52`) while go.mod already pinned `v0.6.1`;
this regeneration closes that gap as well (`task/v1/anchor.proto`,
`VerificationParamsV1` fields 7-13, `DeadlineKindV1.ANCHOR_VERDICT`, the
`Query/TaskFrozenParams` rpc). No hand-written source needed a change: 21
generated files differ and two are new (`task/v1/anchor.pb.go`,
`task/v1/anchor_panel.pb.go`). Hub, Task, shared, Nexus and Cortex use one
Google Protobuf descriptor graph. The previous mixed Node revisions,
handwritten `Frozen*` subsets and duplicate Bus Task types are retired.

The cross-language test vectors in `internal/wirevectors` are `testdata/v1` of
the v0.6.3 release candidate (v0.6.2 plus `task/node_inventory_v1.json`, the
node inventory row of `task/dispatch_v1.json` and the GLM-4.7 parser vectors).
v0.6.2 added `task/anchor_panel_round_v1.json`,
`task/anchor_two_step_sampling_v1.json` and the two input-token vectors to
v0.6.1. Against rc.2, v0.3.0 retires `ModelState.active_profile_count`
(field 4 is reserved: ACTIVE is derived from model support alone), adds the
model-support deactivation cursor that runs after a model is FROZEN or DELISTED
with its per-block budget
`SupportParamsV1.max_model_support_deactivate_items_per_block`, and corrects
comments only in the evidence-commitments framing and the payload modes.

v0.3.1 adds `manifest_uri`, the registrant-hosted pointer to the model
manifest: `ModelProfileProjection.manifest_uri` (field 23, inside the V3
projection and registration digests but not `manifest_hash`),
`ProfileState.manifest_uri` (field 34) and its length cap
`ModelParamsV1.max_manifest_uri_bytes` (field 12). The V3 projection and
registration digests change in place; the projection vector's `manifest_uri`
contains `&`, which canonical JSON writes literally.

v0.3.2 ships the same descriptor byte for byte. It changes one fixture:
`shared/params_v1.json` now sets
`SupportParamsV1.max_model_support_deactivate_items_per_block` to 32, which
moves the `hub_params_v2` digest. Cortex does not derive that digest.

v0.3.3 changes comments only: the descriptor without source info is
identical to v0.3.2's, so the regenerated bindings differ in comments alone.
Its fixtures add vectors and tighten expectations. In
`task_data_auth_v1.json`, each `evidence_kind` mutation now lands on a kind
that is illegal for that object or request, so it is expected to be rejected
before hashing (`reject_before_hash`) instead of changing the digest.

v0.4.0 is a reviewed breaking release, but the break is entirely on the user
request path Cortex never signs or verifies: `SDKRequestEnvelopeV1` is renamed
`SDKRequestEnvelopeV2` (nexus.v1, same field numbers), its signature moves to
65-byte EIP-712 `R||S||V` under the new `"TrueOpen SDK Request"` domain, and the
optional `SessionGrantV1` message lets a short-lived session key sign the read
and delivery-progress requests. Cortex talks to the Builder over Bus envelopes
and SERVICE-signed Task data requests, so no production code references the
renamed types; the regenerated bindings compile without a source change. Every
other proto edit in v0.4.0 is comment-only (`hub/v1/model_profile_state.proto`,
`shared/v1/model_profile.proto`, `task/v1/msg_assignment.proto`, and the
retirement notes on `SubmitOrder`, `FetchOutputRef` and `RefreshCredential`).
The fixtures add `task/generation_params_ranges_v1.json` (the Keeper's
inclusive DecodingParams ranges), `task/order_economics_v1.json` (the
`order_value` derivation), `task/task_order_eip712_v1.json`,
`task/sdk_request_body_v1.json`, `hub/model_registration_chain_v1.json` and
`shared/rest_json_shapes_v1.json`, and revise `shared/account_signing_v1.json`,
`hub/manifest_uri_v1.json` and `task/task_order_v3.json` (mutation rows gain a
machine-readable `edit`; digests unchanged).

v0.5.0 is a reviewed breaking release (wire#42, wire#44). The EIP-712 domain
`chainId` is chosen by the signer and carried as `signature_chain_id`
(`task.v1.SignedOrderV2` field 4, `nexus.v1.SessionGrantV1` field 7,
`nexus.v1.TaskDataRequestAuthV1` field 13, `nexus.v1.SDKRequestEnvelopeV2`
field 14), and `hub.v1.Phase0ParamsV1.evm_chain_id` is removed (field 11
reserved). A CORTEX_SERVICE Task data request carries `signature_chain_id` 0,
which is what Cortex already sends. The text form of a Hash32 in REST and on the
Nexus ingress becomes `0x` followed by 64 lowercase hex; Cortex converts at the
ingress boundary (`internal/builderclient/ingress_hash32.go`). No digest, Store
or preimage bytes change.

The v0.5.0 descriptor is byte for byte the one built from wire main
`41af15b5`, which these bindings were already generated from: the release
commit changes `CHANGELOG.md` only. Pinning the release changes provenance, not
a single generated line.

v0.5.1 adds registered session signing keys (wire#47). A session owner can
register one key on its `StreamState` (fields 7-11: `session_key`,
`session_key_expiry_height`, `session_key_spend_cap`, `session_key_spent`,
`session_key_set_height`), set or clear it through `MsgUpdateSessionKey` (Msg
RPC `UpdateSessionKey`), which emits `session_key_updated` (protocol event code
106). `SessionParamsV1.max_session_key_blocks` (field 11) bounds a
registration, and it moves the `TRUEOPEN_TASK_PARAMS_V1` commitment; Cortex
does not derive that commitment. A `SignedOrderV2` may now recover to the
session's registered key instead of `user_address`. The order, request and
SessionGrant preimages, task and order IDs and the EIP-712 domains are
unchanged, and the Keeper stays the only authority over who may sign: the
daemon checks that a broadcast order carries a signature, not whose it is, so
it admits a session-signed order the Keeper accepted.
`nodewire.VerifySignedOrderEnvelope` still verifies only the wallet branch; it
backs tests, not admission. Cortex signs its Task data
requests as CORTEX_SERVICE, which the new registered-key branch of the Nexus
ingress does not touch. The regenerated bindings differ in eight files
(`nexus/v1/ingress`, `shared/v1/event`, `task/v1/{event, msg_assignment,
msg_session, params, session, tx}`) and compile without a source change. The
fixtures add `task/session_key_authorization_v1.json` and
`task/session_key_amino_v1.json`, and revise `shared/params_v1.json` (the new
parameter and the digests it moves).

916e393 replaces the Phase 0 bus with the direct Builder stream
`nexus.v1.IngressAPI/DispatchStream` (`nexus/v1/dispatch.proto`). It removes the
`bus.v1` package, `BusEnvelope`, the NATS user binding, the per-task Worker
handraise (`WorkerHandraiseV1`, `MsgSubmitWorkerHandraises`), the assignment
beacon and randomness queries, and the events `EventWorkerHandraisesAccepted`,
`EventWorkerAssignmentFinalized` and `EventAssignmentFailed`. It adds the
dispatch record, compensation and omission-challenge messages and events in
`task.v1` (`dispatch*.proto`, `msg_dispatch.proto`, `query_dispatch.proto`,
`value_evidence.proto`) and `hub/v1/dispatch.proto`. Cortex deletes its NATS
transport with the bus; the stream client lands separately.

`cortex.v1` joined that graph in v0.2.1. It used to live in this repository, as
`.proto` sources generated by hand and committed, which is how the schema here
and the copy an SDK reads could drift apart without either side noticing. The
sources are gone from `proto/cortex/v1`; only generated code remains, produced
from the same release descriptor as everything else.

wire **withholds** `cortex.v1`: its fields are not frozen, so the release makes
no compatibility promise about it. That is a statement about the contract, not
about generation -- a withheld package is still in the descriptor and still
generates normally. ADR-0022 assigns further changes to `chat_input`, and wire
releases the package once those land.

What this pins is a rename of the previous contract generation, not an upgrade
of it. The proto packages carry no vendor prefix (`bus.v1`, `task.v1`, `hub.v1`,
`shared.v1`, `nexus.v1`), every signing domain is `TRUEOPEN_*`, the bech32 HRP is
`trueopen`, and the NATS subjects are `trueopen.*`. A domain literal is framed
into its own preimage, so **every digest this repository produces moved with the
rename**. Deploy with Node and Nexus builds of the same generation: a node on
either side of it cannot verify the other's signatures.

Message shapes did not change. The descriptor's vendor-neutral dependency
closure (amino, cosmos, cosmos_proto, gogoproto, google) regenerates byte for
byte against the previous generation's output, which is what shows the rename
carried no field changes with it.

## Phase 1 dispatch (b30fba8)

Cortex runs one `nexus.v1.IngressAPI/DispatchStream` per Builder in
`dispatch.builders` (HTTP/2; h2c only for a devnet plaintext descriptor).
Endpoint and TLS pin come only from the Builder's current on-chain service
descriptor (`NEXUS_GRPC`, `tls_pubkey_hash`); a pin mismatch drops the
descriptor cache and the next reconnect re-reads it. The first frame is
`DispatchStreamBindingV1` signed by the current Cortex service key; every
Builder frame is checked against `QueryCurrentServiceKey(BUILDER)` read once
per committed height, by the key of the generation the frame itself names (see
"Service-key generations" below), and only while that Builder's current key is
ACTIVE. Keepalive probes from this side are even, the Builder's odd.

Frames Cortex sends: `StandingHandraiseV1`, `DispatchAcceptV1`,
`DispatchRejectV1`, `DispatchInputRequestV1`, `VerifierHandraiseV1` and
`VerifyResultSubmittedNoticeV1` (the last two to every stream). Frames it
handles: `HandraiseRootNoticeV1`, `DispatchOfferV1`, `DispatchRevokeV1`,
`DispatchInputResponseV1`, `RecordResultNoticeV1` (a hint; the record is
`QueryDispatchRecord`), `OpenVerifyV1` and `VerifierAssignmentNotifyV1`.
`GetDispatchRoster` is a unary IngressAPI call (signed
`DispatchRosterRequestV1`).

Chain reads: `/hub.v1.Query/{Params,Beacon,VrfKey,CurrentServiceKey}`,
`/task.v1.Query/{Session,Params,DispatchRecord,Task,TaskAssignment,
DispatchCompensationClaim,DispatchCompensationClaimsByBuilder,
DispatchWinnerIneligible,DispatchChallenge,VerifyCommit}`. Events:
`dispatch_recorded`, the compensation `claimed/paid/rebutted` and the
challenge `opened/resolved` events.

**Remote signer prerequisite.** The signing service must register these type
URLs and decode their payloads as ProtoJSON of the generated `task.v1` types
(`txclient.PhaseOneMsgKinds`): `/task.v1.MsgReportDataUnavailable`,
`/task.v1.MsgClaimDispatchCompensation`, `/task.v1.MsgChallengeDispatchOmission`,
`/task.v1.MsgReportDispatchRosterUnavailable`. Each is submitted with the
current service address as submitter, the same address the broadcaster signs as.
A node without `tx.enabled` submits none of them.

The signing service must decode them at b30fba8 too:
`MsgChallengeDispatchOmission` gained `bound_handraise_root` (field 9).

**Not implemented.** The `FetchTaskData(INPUT)` fallback authorized by
`DispatchAcceptV1` (CD §4.2.0 "取 input"): `TaskDataRequestAuthV1` has no slot
for an accept, so input is re-requested on the same stream only.

### Service-key generations (916e393 to b30fba8)

`DispatchTicketV1` (27), `DispatchRecordV1` (22), `SignedHandraiseRootV1` (9),
`DispatchInputResponseV1` (9), `DispatchRevokeV1` (6), `RecordResultNoticeV1`
(6) and `DispatchResultHeaderV1` (6) now sign the Builder's
`service_authorization_nonce`, which moves every one of their signing digests.
`CurrentServiceKeyViewV1` retains one previous generation
(`previous_service_pubkey`, `previous_service_authorization_nonce`,
`previous_retired_height`) and an explicit emergency-revoke `revoked_height`.
A retained Builder message keeps its original signed bytes across reconnect and
the Builder's key cutover, so Cortex selects the key by the message's own nonce
(`dispatchwire.BuilderKeys`):

- every Builder frame: signature by the named generation (current or previous),
  nonce positive, Builder's current key ACTIVE; a key observed REVOKED closes
  the stream at the next keepalive tick;
- ticket and handraise root: wire `VerifyDispatchProof`; a previous key proves
  a ticket only while max(order earliest_submit_height, ticket
  bound_change_height) is below `previous_retired_height`, a root only while
  its own root_height is;
- input response, revoke and record notice for a held ticket: wire
  `VerifyTicketBoundDispatchProof` against the stored ticket (nonce not older
  than the ticket's, same cutoff);
- `BuilderMessageBindingV1` nonces (`OpenVerifyV1`,
  `VerifierAssignmentNotifyV1`) may name the current or previous generation.

Cortex signs none of the messages that gained the nonce; its accept, reject,
binding and handraise nonces are unchanged. Rotation activates at the fixed
E+2 epoch start (`old_material_close_height` is reserved). A Builder with a
pending rotation keeps signing with its current key, and Cortex rejects its
tickets (INVALID_TICKET, `builder_service_key_rotation_pending`) for an order
whose earliest_submit_height has reached the activation height. Reject code 37
(`SERVICE_KEY_ROTATION_PENDING`) is reserved and 38 is `SEQUENCE_NOT_NEXT`;
Cortex maps neither. An omission proof from a newer root carries the round's
signed bound root as `bound_handraise_root` and uses only roots with
root_height + 2 <= earliest_submit_height.

`QuerySessionResponse` now returns the Session's frozen params and version.
Recording and claim timing use them, never the current Task params: D_ticket
is the order anchor plus the Session's `record_deadline_blocks`, the claim
window is the Session's, and check 2 bounds order_expire_height -
earliest_submit_height by its `max_order_lifetime_blocks`. A claim needs the
retained Session; a CLOSED one admits it only while max(order
earliest_submit_height, ticket bound_change_height) is below `closed_height`.
Claims are keyed by (session, sequence): a dismissed claim replaced by
another ticket's no longer resolves by ticket, so a rebutted event read at or
past its height dismisses the local claim instead of retrying.

The new Builder-to-Builder `nexus/v1/builder_sync.proto` is not generated:
Cortex is not a party to it and `ingress.proto` does not import it.

## Model support relay (e365a48)

e365a48 adds `IngressAPI.SubmitModelSupportConfirmation` (wire
`docs/MODEL_SUPPORT_RELAY.md`); no other message, signing byte or chain message
changes. The request carries `epoch_index` and the protobuf binary of the
existing `hub.v1.ModelSupportConfirmationV1`; the Builder batches it into
`MsgBatchConfirmModelSupport` and pays the fee.

Cortex submits the daily support confirmation with its own transaction when
its signer can build Cosmos transactions (the remote service and the in-process
`file://` keystore signer both can). Otherwise it
relays the same signed confirmation to the first Builder in
`dispatch.builders` that accepts it, and checks the echoed
`confirmation_signing_digest`. Within an epoch every retry resends the
material already signed. `relay_accepted` is only the Builder's queue: the
SupportRenewer keeps reading the chain's support rows, and while they still
read stale it resubmits the same confirmation every
`SupportResubmitInterval` (2 minutes) instead of every Keeper poll.

## Reproduction

The descriptor in use is the `wire.binpb` asset of the wire `v0.6.3` release,
commit `603bb7e860428fac7707841019ac61476c012d93`, committed as
`proto/testdata/wire-v0.6.3.binpb`. Its SHA-256 is
`5b46a8a041992811e6cf2be799d41bddf12856c03f268382bc72b14dddab18be` (the
release's `wire.binpb.sha256`). Regenerating from it with the toolchain below
changes the content of three files against the wire#69 bindings:
`task/v1/anchor.pb.go` and `shared/v1/model_profile.pb.go` (comments only) and
`hub/v1/event.pb.go` (`CANDIDATE_SLOT_EVICT_REASON_BOND_LOST`, wire#70); every
other file generates the same content and keeps its header. go.mod pins
`github.com/TrueOpen/wire v0.6.3`, whose dispatch package encodes the
`DispatchRecordV1` round `pass` and attempt `reject_reason`, and the vendored
fixtures in `internal/wirevectors/testdata/v0.6.3` are the release's.

The previous descriptor, `proto/testdata/wire-pr69.binpb` (SHA-256
`12b762684ce5c6c2b69e946e78960dca29b4c367c9698cf2883078e5aff5be18`), was a
`buf build` of the wire#69 candidate tree with the buf version wire's
`contract.yml` pins:

```sh
git clone https://github.com/TrueOpen/wire && cd wire
git checkout be633fcdb038525c985d699d6a7bef7b521e3696 && mkdir -p build
go run github.com/bufbuild/buf/cmd/buf@v1.71.0 build -o build/wire.binpb
shasum -a 256 build/wire.binpb
```

The buf version is part of the pin. A different one may lay the same contract
out differently, and the checksum is then the only thing that would notice.

Before the release the descriptor came from wire commit
`30d1b61e8c000532a02b5f48f923414c1999e4bb`, the v0.6.3 release candidate, which
built to
`bf2186f47f9c4d6df4d6b58296ec7ee55186f24c3d007756be7e200a7bda0398`, and then
from the head of TrueOpen/wire#69. The same buf reproduces each of those images
byte for byte, so a digest change between them is the contract's and not the
builder's. While #69 was unmerged the bindings came from its branch and
`go.mod` stayed on the release candidate, because that branch re-encodes
`DispatchRecordV1` and the dispatch vectors then pinned still signed it
without. v0.6.3 carries #69, so the descriptor, `go.mod` and the vendored
fixtures are now all the release's and that split is over.

Generation uses `protoc v6.33.2`, `protoc-gen-go v1.36.11`,
`protoc-gen-connect-go v1.18.1` and `protoc-gen-go-grpc v1.6.2`. Install these
tools before running. Where `protoc` is not installed, `scripts/wiregen` drives
the same plugins through `buf generate` over the descriptor image; the plugin
output is the same and only the `protoc` line of the file header reads
`(unknown)`. The files regenerated for `v0.6.4-two-step-sampling.2` were produced that
way. For v0.6.2 `protoc` was used: only the six files whose content changed were
adopted and carry `protoc v6.33.2`; every other file generated identical
content and keeps its existing header.

The three service plugins are not interchangeable and each covers one file:
connect-go generates the Nexus ingress client, go-grpc generates the
model-service client, and go covers every selected file. Running either service
plugin over the other's file would emit a second, unused client for the same
service.

```sh
make proto-gen-chain CHAIN_GEN_OUT=bin/wire-review
make proto-drift-chain
```

The output directory must be empty. Generation never deletes files or writes
into the committed tree. Review generated output before adopting it.
`scripts/wiregen` verifies the descriptor checksum and generates every v1 Hub,
Task, shared and Cortex source plus Nexus ingress and their transitive imports.
Explicit Go import mappings keep these dependencies local under `proto/`;
Google well-known types use the Protobuf runtime. No Cosmos SDK application
dependency or handwritten protobuf subset is needed.

`TestChainBindingsMatchReleasedDescriptor` compares the complete compiled
contract descriptors, including field numbers, types, oneofs and services,
against the pinned descriptor. Source locations and Buf compiler metadata are excluded. A duplicate type
registration fails process startup. Import checks prevent accidental SDK imports.
Nexus provenance is also recorded in `proto/nexus/v1/README.md`.
`proto/cortex/v1` remains Cortex's own model-service contract.

## Active Contracts

Released fixture bytes are kept unchanged under `internal/wirevectors/testdata/v0.6.3`.
wire v0.3.0 is a reviewed breaking release:

- `model_id` is a Hash32 (`TRUEOPEN_MODEL_ID_V1`). Cortex carries it as 64
  lowercase hex; operators configure it explicitly and the daemon binds it to
  the chain ModelState's `repo_id` at startup. Support and capability are
  model-scoped.
- TaskOrderV3 (EIP-712 domain version 3, `bytes32 modelId`), InferReceiptV3 and
  ResultReceiptV3 are the only active order and receipt contracts. Every
  encryption key slot is ZERO32 in plaintext.
- Worker evidence is two bundles. WORKER_TOKEN_OPENING (kind 4,
  `TRUEOPEN_WORKER_TOKEN_COMMITMENT_V1`) holds the generated and input token
  IDs; WORKER_VALUE_OPENING (kind 1, `TRUEOPEN_WORKER_VALUE_COMMITMENT_V3`)
  holds `worker_values`, the fixed-point value leaves rooted by
  `worker_value_root`. A receipt commits [value, token], and each bundle is
  uploaded and finalized under its own kind.
- The commit binds `verifier_value_root` and the salt (ResultCommitmentV3); the
  metric leaf (V3) binds the same root, and VerifierResultPayloadV2 carries it.
- OUTPUT uses signed Header/Chunk/Fin streams; the Worker signs the plaintext
  OutputStreamHeaderV2. Chunk boundaries are committed by
  `TRUEOPEN_OUTPUT_MMR_V1`, and an empty output is exactly one empty leaf.
- FinalizeTaskResult is the only transition to READY and the only source of
  Worker output/evidence storage confirmations.

The daemon still schedules first-round verification only. It now explicitly
quarantines an unsupported effective round instead of relabeling it as round one.
Automatic challenge-round execution requires separate per-round durable state.
This migration does not introduce that workflow.

Deploy with compatible Node and Nexus builds together. Drain outstanding work
before replacing the previous protocol: V2 orders, receipts and evidence cannot
be resumed as V3 material by changing their version labels.

## C4 candidate overlay (development state, not mergeable as is)

The V1 audit material plane (C4) needs messages that no wire release carries
yet: `task.v1.SignedMaterialReceiptV1`, `MsgSubmitSignedMaterialReceipt`, the
read-only `task.v1.Query/V1AuditMaterial` and `V1DrawHeightSeed` with
`MaterialLockState`, `DrawHeightSeedState` and their enums (C1/C2/C4), the
Worker-to-Builder `nexus.v1.AuditMaterialService` and the Builder-to-Worker
`cortex.v1.AuditKeyService`. They come from the unreleased candidate
descriptor `proto/testdata/wire-c4-candidate.binpb` (SHA-256
`f0a4c8c965a8c0eafe8f1a029d75b66229c89d1a3b2b1db7c7c8be6f5e22431d`,
`buf build` v1.71.0 of TrueOpen/wire `feat/v1-C4-materials` at `b9a10d1`:
the C4 contract `00e0a6b` merged with the D3 integration wire `fd1972f`
(`35c05e5`), plus the additive C4 `VerificationParamsV1` fields 106/107
(`c2a4e2b`) and the audit round 1 changes (`b9a10d1`:
`AuditUploadConfirmRequestV1.key_service_endpoint = 10` and
`key_service_tls_cert_sha256 = 11`, `ModelAuditConfigState.v1_audit_material_supported = 12`,
`DISPATCH_REJECT_CODE_V1_MODEL_V1_AUDIT_UNSUPPORTED = 46`). Of the six generated
files only `nexus/v1/audit_material.pb.go` changed with `b9a10d1`; the two
released-file additions of `b9a10d1` (hub `ModelAuditConfigState`, task
`DispatchRejectCodeV1`) are not reached by the six files and are not
regenerated: Cortex reads neither.
`go.mod` points `replace github.com/TrueOpen/wire` at the sibling
`../v1-C4-wire` checkout for the same reason (`wire/auditmaterial`).

`go run ./scripts/wiregen -c4-candidate -out <empty dir>` regenerates exactly
six files and nothing else:

- `task/v1/msg_verification.pb.go` (the only released file among them: the
  candidate adds messages, keeps every released message, enum and import),
- `task/v1/v1_audit.pb.go`, `task/v1/v1_consequence.pb.go`,
  `task/v1/query_v1_material.pb.go`,
- `nexus/v1/audit_material.pb.go` + `nexusv1connect/audit_material.connect.go`,
- `cortex/v1/audit_key.pb.go` + `cortexv1connect/audit_key.connect.go`.

Generated with protoc-gen-go v1.36.11 and protoc-gen-connect-go v1.18.1 through
buf (no protoc), so their header reads `protoc (unknown)`. Every other binding
is unchanged and still from v0.6.3.

Guards (`internal/devex/chain_bindings_test.go`):
`TestChainBindingsMatchReleasedDescriptor` skips these six files;
`TestC4CandidateBindingsMatchCandidateDescriptor` requires them to equal the
candidate descriptor and requires every type they reach outside themselves to
be defined identically in the release and in the candidate (so the released
bindings they resolve to encode what the candidate encodes), except the enum
values listed in `c4AdditiveEnumValues` (today `DispatchRejectCodeV1` 46,
reached through `msg_verification.proto`): an added value of an open proto3
enum encodes as its number in the released binding too;
`TestC4CandidateKeepsReleasedMsgVerification` requires the candidate
`msg_verification.proto` to keep every released message and enum unchanged.

**Undo at release:** tag the wire release that carries C1/C2/C4, pin it in
`go.mod` and delete the `replace` line, put its descriptor in `proto/testdata`,
regenerate all bindings from it with plain `wiregen`, then delete
`wire-c4-candidate.binpb`, the `-c4-candidate` mode and `C4CandidateFiles` of
`scripts/wiregen`, and the two `TestC4Candidate*` tests with their helpers.
