// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
// Bedrock permission for the explainer, scoped to the configured model.
//
// It cannot invoke any other foundation model or inference profile in the account.
// Converse needs bedrock:InvokeModel on what is called:
//   * a foundation model ID ("<provider>.<model>-v1:0")   -> that model in this Region
//   * a cross-Region inference profile ("us.<provider>.<model>-v1:0") -> the profile in this Region, plus the underlying
//     model in every Region the profile can route to (the Region is not known in advance, hence "*")
//   * an ARN of either of the above                       -> the same, taken from the ARN
//   * an application inference profile ARN                -> that ARN; its models cannot be derived from the
//     ID, so the underlying model must be given as bedrockFoundationModelId.

const GEO_PREFIXES = ['us', 'us-gov', 'eu', 'apac', 'global', 'jp', 'au', 'ca'];
const MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,199}$/;

export interface BedrockScope {
  partition: string;
  region: string;
  account: string;
}

function modelArn(scope: BedrockScope, region: string, modelId: string): string {
  return `arn:${scope.partition}:bedrock:${region}::foundation-model/${modelId}`;
}

function fromProfileId(scope: BedrockScope, region: string, profileId: string): string[] {
  const base = profileId.slice(profileId.indexOf('.') + 1);
  return [
    `arn:${scope.partition}:bedrock:${region}:${scope.account}:inference-profile/${profileId}`,
    modelArn(scope, '*', base),
  ];
}

export function isProfileId(modelId: string): boolean {
  const first = modelId.split('.')[0];
  return modelId.split('.').length >= 3 && GEO_PREFIXES.includes(first);
}

/** Resources for bedrock:InvokeModel. Throws on an ID it cannot scope, so a typo fails at synth time. */
export function bedrockResources(scope: BedrockScope, modelId: string, foundationModelId?: string): string[] {
  const id = modelId.trim();
  if (id.startsWith('arn:')) {
    const m = /^arn:[\w-]+:bedrock:([a-z0-9-]*):(\d{12})?:(foundation-model|inference-profile|application-inference-profile)\/(.+)$/.exec(id);
    if (!m) throw new Error(`bedrockModelId is not a Bedrock model or inference profile ARN: ${id}`);
    const [, region, , kind, rest] = m;
    if (kind === 'foundation-model') return [id];
    if (kind === 'inference-profile') return [id, modelArn(scope, '*', rest.slice(rest.indexOf('.') + 1))];
    if (!foundationModelId || !MODEL_ID_RE.test(foundationModelId)) {
      throw new Error('An application inference profile needs bedrockFoundationModelId (the model it calls), '
        + 'so the permission can be scoped.');
    }
    return [id, modelArn(scope, region ? '*' : scope.region, foundationModelId)];
  }
  if (!MODEL_ID_RE.test(id)) throw new Error(`bedrockModelId is not a valid model or profile ID: ${id}`);
  return isProfileId(id) ? fromProfileId(scope, scope.region, id) : [modelArn(scope, scope.region, id)];
}
