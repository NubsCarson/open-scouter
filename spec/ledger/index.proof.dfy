lemma AddOneStr(xs: seq<string>, v: string)
  ensures forall x :: x in xs + ProofLib.Filter((set_x: string) => !((set_x in xs)), [v]) <==> x in xs || x == v
{
  forall x
    ensures x in xs + ProofLib.Filter((set_x: string) => !((set_x in xs)), [v]) <==> x in xs || x == v
  {
    ProofLib.FilterMember((set_x: string) => !((set_x in xs)), [v], x);
  }
}

lemma CreatePlanSetsBridge(s: LedgerState, planId: string, reqKey: string, digest: string, direction: core_SwapDirection, minOut: int, by_: core_Actor)
  ensures createPlan(s, planId, reqKey, digest, direction, minOut, by_).usedPlanKeys == s.usedPlanKeys + ProofLib.Filter((set_x: string) => !((set_x in s.usedPlanKeys)), [reqKey])
  ensures createPlan(s, planId, reqKey, digest, direction, minOut, by_).usedPlanIds == s.usedPlanIds + ProofLib.Filter((set_x: string) => !((set_x in s.usedPlanIds)), [planId])
{}

lemma ApproveSetsBridge(s: LedgerState, submitKey: string, digest: string, sig: string, by_: core_Actor)
  ensures approveStewardPlan(s, submitKey, digest, sig, by_).usedSubmitKeys == s.usedSubmitKeys + ProofLib.Filter((set_x: string) => !((set_x in s.usedSubmitKeys)), [submitKey])
  ensures approveStewardPlan(s, submitKey, digest, sig, by_).usedSignatures == s.usedSignatures + ProofLib.Filter((set_x: string) => !((set_x in s.usedSignatures)), [sig])
{}

lemma createPlan_ensures(s: LedgerState, planId: string, reqKey: string, digest: string, direction: core_SwapDirection, minOut: int, by_: core_Actor)
  ensures (inv(s) ==> canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) ==> alwaysCustodyIsSteward(createPlan(s, planId, reqKey, digest, direction, minOut, by_)))
  ensures (inv(s) ==> canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) ==> alwaysCountersValid(createPlan(s, planId, reqKey, digest, direction, minOut, by_)))
  ensures (inv(s) ==> canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) ==> alwaysPendingPlanRecordedAndPositive(createPlan(s, planId, reqKey, digest, direction, minOut, by_)))
  ensures (inv(s) ==> canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) ==> alwaysActionBindsAdmittedPlan(createPlan(s, planId, reqKey, digest, direction, minOut, by_)))
  ensures (inv(s) ==> canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) ==> alwaysNoActionMeansZeroAttempts(createPlan(s, planId, reqKey, digest, direction, minOut, by_)))
  ensures (inv(s) ==> canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) ==> alwaysFinalizedMeetsMinimum(createPlan(s, planId, reqKey, digest, direction, minOut, by_)))
  ensures (inv(s) ==> canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) ==> alwaysUnknownOrFailedHadBroadcastAttempt(createPlan(s, planId, reqKey, digest, direction, minOut, by_)))
  ensures (inv(s) ==> canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) ==> stepSignedPersistedBeforeBroadcast(s, "createPlan", createPlan(s, planId, reqKey, digest, direction, minOut, by_)))
  ensures (inv(s) ==> canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) ==> stepTerminalActionImmutable(s, "createPlan", createPlan(s, planId, reqKey, digest, direction, minOut, by_)))
  ensures (inv(s) ==> canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) ==> stepMonotonicTimeAndHeight(s, "createPlan", createPlan(s, planId, reqKey, digest, direction, minOut, by_)))
{
  if inv(s) && canCreatePlan(s, planId, reqKey, digest, direction, minOut, by_) {
    CreatePlanSetsBridge(s, planId, reqKey, digest, direction, minOut, by_);
    AddOneStr(s.usedPlanKeys, reqKey);
    AddOneStr(s.usedPlanIds, planId);
  }
}

lemma approveStewardPlan_ensures(s: LedgerState, submitKey: string, digest: string, sig: string, by_: core_Actor)
  ensures (inv(s) ==> canApproveStewardPlan(s, submitKey, digest, sig, by_) ==> alwaysCustodyIsSteward(approveStewardPlan(s, submitKey, digest, sig, by_)))
  ensures (inv(s) ==> canApproveStewardPlan(s, submitKey, digest, sig, by_) ==> alwaysCountersValid(approveStewardPlan(s, submitKey, digest, sig, by_)))
  ensures (inv(s) ==> canApproveStewardPlan(s, submitKey, digest, sig, by_) ==> alwaysPendingPlanRecordedAndPositive(approveStewardPlan(s, submitKey, digest, sig, by_)))
  ensures (inv(s) ==> canApproveStewardPlan(s, submitKey, digest, sig, by_) ==> alwaysActionBindsAdmittedPlan(approveStewardPlan(s, submitKey, digest, sig, by_)))
  ensures (inv(s) ==> canApproveStewardPlan(s, submitKey, digest, sig, by_) ==> alwaysNoActionMeansZeroAttempts(approveStewardPlan(s, submitKey, digest, sig, by_)))
  ensures (inv(s) ==> canApproveStewardPlan(s, submitKey, digest, sig, by_) ==> alwaysFinalizedMeetsMinimum(approveStewardPlan(s, submitKey, digest, sig, by_)))
  ensures (inv(s) ==> canApproveStewardPlan(s, submitKey, digest, sig, by_) ==> alwaysUnknownOrFailedHadBroadcastAttempt(approveStewardPlan(s, submitKey, digest, sig, by_)))
  ensures (inv(s) ==> canApproveStewardPlan(s, submitKey, digest, sig, by_) ==> stepSignedPersistedBeforeBroadcast(s, "approveStewardPlan", approveStewardPlan(s, submitKey, digest, sig, by_)))
  ensures (inv(s) ==> canApproveStewardPlan(s, submitKey, digest, sig, by_) ==> stepTerminalActionImmutable(s, "approveStewardPlan", approveStewardPlan(s, submitKey, digest, sig, by_)))
  ensures (inv(s) ==> canApproveStewardPlan(s, submitKey, digest, sig, by_) ==> stepMonotonicTimeAndHeight(s, "approveStewardPlan", approveStewardPlan(s, submitKey, digest, sig, by_)))
{
  if inv(s) && canApproveStewardPlan(s, submitKey, digest, sig, by_) {
    ApproveSetsBridge(s, submitKey, digest, sig, by_);
    AddOneStr(s.usedSubmitKeys, submitKey);
    AddOneStr(s.usedSignatures, sig);
  }
}
